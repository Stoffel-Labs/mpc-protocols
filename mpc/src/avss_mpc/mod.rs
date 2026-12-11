use crate::common::wire_format;
use crate::{
    avss_mpc::{
        input::{
            input::{AvssInputClient, AvssInputServer},
            AvssInputError, AvssInputMessage,
        },
        mul::{multiplication::Multiply, MulError, MultMessage},
        output::{
            output::{AvssOutputClient, AvssOutputServer},
            AvssOutputError, AvssOutputMessage,
        },
        share_gen::{share_gen_avss::RanShaAvssNode, RanShaAvssError},
        triple_gen::{triple_gen::TripleGenNode, BeaverTriple, TripleGenError},
    },
    common::{
        rbc::{rbc_store::Msg, RbcError},
        share::{
            avss::{AvssAgreementMessage, AvssError, AvssMessage},
            feldman::FeldmanShamirShare,
            shamir::Shamirshare,
        },
        utils::deser_bounded_vec,
        MPCProtocol, PreprocessingMPCProtocol, ProtocolSessionId, ProtocolTag, RBC,
    },
};
use ark_ec::CurveGroup;
use ark_ff::{FftField, PrimeField};
use ark_serialize::{CanonicalDeserialize, SerializationError};
use ark_std::rand::{
    rngs::{OsRng, StdRng},
    Rng, SeedableRng,
};
use async_trait::async_trait;
use bincode::ErrorKind;
use serde::{Deserialize, Serialize};
use std::{fmt, sync::Arc, time::Duration};
use stoffelnet::network_utils::{ClientId, Network, NetworkError, PartyId};
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{info, warn};
const MAX_MESSAGE_SIZE: u64 = 10 * 1024 * 1024; // 10 MiB
/// Keeps vectorized protocol rounds comfortably below the wire-size limit even
/// at the maximum supported party count and threshold.
const MAX_AVSS_BATCH_SIZE: usize = 128;

// A dealing chunked at `MAX_AVSS_BATCH_SIZE` is decoded by `AvssNode::process`, which rejects
// anything above its own `MAX_DEAL_BATCH`. If this chunk size ever exceeded that limit, honest
// dealings would be silently rejected as malformed — so catch the drift at compile time.
const _: () = assert!(MAX_AVSS_BATCH_SIZE <= crate::common::share::avss::MAX_DEAL_BATCH);

const MAX_TRIPLE_CHECK_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

pub mod input;
pub mod mul;
pub mod output;
pub mod share_gen;
#[cfg(feature = "statistics")]
pub mod statistics;
pub mod triple_gen;

#[derive(Error, Debug)]
pub enum AvssMPCError {
    #[error("network error: {0:?}")]
    NetworkError(#[from] NetworkError),
    #[error("there is not enough preprocessing to complete the protocol")]
    NotEnoughPreprocessing,
    #[error("Already reserved batch")]
    AlreadyReserved,
    #[error("Not Supported")]
    NotSupported,
    #[error("error in share generation: {0:?}")]
    RanShaAvssError(#[from] RanShaAvssError),
    #[error("error in avss generation: {0:?}")]
    AvssError(#[from] AvssError),
    #[error("error in the RBC: {0:?}")]
    RbcError(#[from] RbcError),
    /// Error during the serialization using [`bincode`].
    #[error("error during the serialization using bincode: {0:?}")]
    BincodeSerializationError(#[from] Box<ErrorKind>),
    #[error("failed to join spawned task")]
    JoinError,
    #[error("output channel closed before result was received")]
    ChannelClosed,
    #[error("error in the Mul: {0:?}")]
    MulError(#[from] MulError),
    #[error("error in triple generation protocol: {0:?}")]
    TripleGenError(#[from] TripleGenError),
    #[error("the protocol cannot be executed any more")]
    LimitError,
    #[error("instance ID {0:?} is incorrect")]
    InstanceIdError(u32),
    #[error("Party Id is out of bounds")]
    InvalidPartyId,
    #[error("Invalid threshold t={0} for n={1}, must satisfy t < ceil(n / 3)")]
    InvalidThreshold(usize, usize),
    #[error("Party size is too large")]
    InvalidPartySize,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("error in Input: {0:?}")]
    InputError(#[from] AvssInputError),
    #[error("error in Output: {0:?}")]
    OutputError(#[from] AvssOutputError),
    #[error("session id {0:?} uses reserved bits: not a canonically constructed session id")]
    InvalidSessionId(AvssSessionId),
}

pub struct AvssMPCClient<F: FftField, R: RBC, G: CurveGroup<ScalarField = F>> {
    pub id: usize,
    pub input: AvssInputClient<F, R, G>,
    pub output: AvssOutputClient<F, G>,
}

// implement manually because derive(Clone) requires R: Clone, which is not needed at all
impl<F, R, G> Clone for AvssMPCClient<F, R, G>
where
    F: FftField,
    R: RBC,
    G: CurveGroup<ScalarField = F>,
{
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            input: self.input.clone(),
            output: self.output.clone(),
        }
    }
}

impl<F: FftField, R: RBC<Id = AvssSessionId>, G: CurveGroup<ScalarField = F>>
    AvssMPCClient<F, R, G>
{
    pub fn new(
        id: usize,
        n: usize,
        t: usize,
        instance_id: u32,
        inputs: Vec<F>,
        input_len: usize,
    ) -> Result<Self, AvssMPCError> {
        if id < n || id > u8::MAX as usize {
            return Err(AvssInputError::InvalidClientId(id, n).into());
        }
        let input = AvssInputClient::new(id, n, t, instance_id, inputs)?;
        let output = AvssOutputClient::new(id, n, t, instance_id, input_len)?;
        Ok(Self { id, input, output })
    }

    pub async fn process<N: Network + Send + Sync>(
        &mut self,
        sender_id: ClientId,
        raw_msg: Vec<u8>,
        net: Arc<N>,
    ) -> Result<(), AvssMPCError> {
        let wrapped: AvssWrappedMessage =
            wire_format::deserialize_limited(&raw_msg, MAX_MESSAGE_SIZE)?;

        match wrapped {
            AvssWrappedMessage::Input(input_msg) => {
                self.input.process(sender_id, input_msg, net).await?;
            }
            AvssWrappedMessage::Output(output_msg) => {
                self.output.process(sender_id, output_msg).await?
            }
            _ => warn!("Incorrect message type received at client"),
        }
        Ok(())
    }
}

/// Configuration options for the AvssMPCNode protocol.
#[derive(Clone, Debug)]
pub struct AvssMPCNodeOpts<F, G>
where
    F: FftField,
    G: CurveGroup<ScalarField = F>,
{
    /// Private key of the party.
    pub sk_i: F,
    /// Public key of the rest of the parties.
    ///
    /// This public key is computed as `pk_i = g^{sk_i}`.
    pub pk_map: Arc<Vec<G>>,
    /// Number of parties in the protocol.
    pub n_parties: usize,
    /// Upper bound of corrupt parties.
    pub threshold: usize,
    /// Number of random double sharing pairs that need to be generated.
    pub n_v_random_shares: usize,
    /// Number of triples
    pub n_triples: usize,
    /// Instance ID
    pub instance_id: u32,
    /// Timeout to abort the protocol.
    pub timeout: Duration,
}

impl<F, G> AvssMPCNodeOpts<F, G>
where
    F: FftField,
    G: CurveGroup<ScalarField = F>,
{
    /// Creates a new struct of initialization options for the AvssMPCNode protocol.
    pub fn new(
        n_parties: usize,
        threshold: usize,
        n_v_random_shares: usize,
        n_triples: usize,
        sk_i: F,
        pk_map: Arc<Vec<G>>,
        instance_id: u32,
        timeout: Duration,
    ) -> Result<Self, AvssMPCError> {
        // No of parties should not exceed 255
        if n_parties > 255 {
            return Err(AvssMPCError::InvalidPartySize);
        }
        if !(threshold < n_parties.div_ceil(3)) {
            return Err(AvssMPCError::InvalidThreshold(threshold, n_parties));
        }
        Ok(Self {
            n_parties,
            threshold,
            n_v_random_shares,
            n_triples,
            sk_i,
            pk_map,
            instance_id,
            timeout,
        })
    }

    pub fn set_timeout(&mut self, secs: u64) {
        self.timeout = Duration::from_secs(secs)
    }
}

#[derive(Clone, Debug)]
pub struct AvssMPCNodePreprocMaterial<F: FftField, G: CurveGroup<ScalarField = F>> {
    /// A pool of verifiable random shares
    v_random_shares: Vec<FeldmanShamirShare<F, G>>,
    /// A pool of beaver triples
    triples: Vec<BeaverTriple<F, G>>,
}

impl<F, G> AvssMPCNodePreprocMaterial<F, G>
where
    F: FftField,
    G: CurveGroup<ScalarField = F>,
{
    /// Generates empty preprocessing material storage.
    pub fn empty() -> Self {
        Self {
            v_random_shares: Vec::new(),
            triples: Vec::new(),
        }
    }

    /// Adds the provided new preprocessing material to the current pool.
    pub fn add(
        &mut self,
        mut triples: Option<Vec<BeaverTriple<F, G>>>,
        mut v_random_shares: Option<Vec<FeldmanShamirShare<F, G>>>,
    ) {
        if let Some(shares) = &mut v_random_shares {
            self.v_random_shares.append(shares);
        }
        if let Some(shares) = &mut triples {
            self.triples.append(shares);
        }
    }

    /// Returns the number of triples, and the number of random shares
    /// respectively.
    pub fn len(&self) -> (usize, usize) {
        (self.triples.len(), self.v_random_shares.len())
    }

    /// Takes verifiable random shares from the storage.
    pub fn take_v_random_shares(
        &mut self,
        n_shares: usize,
    ) -> Result<Vec<FeldmanShamirShare<F, G>>, AvssMPCError> {
        if n_shares > self.v_random_shares.len() {
            return Err(AvssMPCError::NotEnoughPreprocessing);
        }
        Ok(self.v_random_shares.drain(0..n_shares).collect())
    }

    /// Takes multiplication triples from the storage.
    pub fn take_triples(
        &mut self,
        n_shares: usize,
    ) -> Result<Vec<BeaverTriple<F, G>>, AvssMPCError> {
        if n_shares > self.triples.len() {
            return Err(AvssMPCError::NotEnoughPreprocessing);
        }
        Ok(self.triples.drain(0..n_shares).collect())
    }
}

/// Information pertaining a AvssMPCNode protocol participant.
#[derive(Clone, Debug)]
pub struct AvssMPCNode<F: PrimeField, R: RBC, G: CurveGroup<ScalarField = F>> {
    /// ID of the current execution node.
    pub id: PartyId,
    /// Preprocessing material used in the protocol execution.
    pub preprocessing_material: Arc<Mutex<AvssMPCNodePreprocMaterial<F, G>>>,
    // Preprocessing parameters.
    pub params: AvssMPCNodeOpts<F, G>,
    pub share_gen_avss: RanShaAvssNode<F, R, G>,
    pub triple_gen: TripleGenNode<F, R, G>,
    pub mul_node: Multiply<F, R, G>,
    pub input_server: AvssInputServer<F, R, G>,
    pub output_server: AvssOutputServer,
    pub counters: SubProtocolCounters,
    /// Shared byte and message counters.  Updated by [`statistics::CountingNetwork`]
    /// (sends) and by [`process`](Self::process) (receives).  Only present with the
    /// `statistics` feature.
    #[cfg(feature = "statistics")]
    pub statistics_counters: std::sync::Arc<statistics::NodeStatisticsCounters>,
}

#[cfg(feature = "statistics")]
impl<F, R, G> AvssMPCNode<F, R, G>
where
    F: PrimeField,
    R: RBC<Id = AvssSessionId>,
    G: CurveGroup<ScalarField = F>,
{
    /// Wraps `inner` in a [`statistics::CountingNetwork`] that shares this node's
    /// statistics counters.  Pass the resulting wrapper (or an `Arc` of it) wherever
    /// the protocol accepts `Arc<N>` to automatically record outbound bytes and
    /// message types.  Received bytes and message types are recorded by
    /// [`process`](Self::process).
    ///
    /// Only available with the `statistics` cargo feature.
    pub fn counting_network<N: Network>(&self, inner: N) -> statistics::CountingNetwork<N> {
        statistics::CountingNetwork::new(inner, std::sync::Arc::clone(&self.statistics_counters))
    }

    /// Returns a best-effort snapshot of all statistics counters.
    ///
    /// Only available with the `statistics` cargo feature.
    pub fn statistics_snapshot(&self) -> statistics::NodeStatisticsSnapshot {
        self.statistics_counters.snapshot()
    }
}

#[derive(Clone, Debug)]
pub struct SubProtocolCounter(Arc<Mutex<Option<u64>>>);

trait GetNext<T> {
    async fn get_next(&self) -> Result<T, AvssMPCError>;
}

impl GetNext<u64> for SubProtocolCounter {
    async fn get_next(&self) -> Result<u64, AvssMPCError> {
        let mut counter = self.0.lock().await;

        match &mut *counter {
            None => Err(AvssMPCError::LimitError),
            Some(value) => {
                let current = *value;
                // 64-bit exec_id: for all practical workloads this never saturates. Guard the
                // theoretical u64::MAX wrap so the counter faults loudly instead of silently
                // aliasing an old exec_id.
                if *value == u64::MAX {
                    *counter = None;
                } else {
                    *value += 1;
                }
                Ok(current)
            }
        }
    }
}

/// Per sub-protocol there is a counter to increment the exec ID within the
/// session ID and distinguish different executions of the same sub-protocol.
/// The exec ID is a `u64` (64 bits in the session id).
#[derive(Clone, Debug)]
pub struct SubProtocolCounters {
    pub ran_sha_avss_counter: SubProtocolCounter,
    pub triple_counter: SubProtocolCounter,
    pub mul_counter: SubProtocolCounter,
    pub input_counter: SubProtocolCounter,
}

impl SubProtocolCounters {
    pub fn new() -> Self {
        Self {
            ran_sha_avss_counter: SubProtocolCounter(Arc::new(Mutex::new(Some(0)))),
            triple_counter: SubProtocolCounter(Arc::new(Mutex::new(Some(0)))),
            mul_counter: SubProtocolCounter(Arc::new(Mutex::new(Some(0)))),
            input_counter: SubProtocolCounter(Arc::new(Mutex::new(Some(0)))),
        }
    }
}

#[async_trait]
impl<F, R, N, G> MPCProtocol<F, FeldmanShamirShare<F, G>, N> for AvssMPCNode<F, R, G>
where
    N: Network + Send + Sync + 'static,
    F: PrimeField,
    R: RBC<Id = AvssSessionId>,
    G: CurveGroup<ScalarField = F>,
{
    type MPCOpts = AvssMPCNodeOpts<F, G>;
    type Error = AvssMPCError;

    fn setup(
        id: PartyId,
        params: Self::MPCOpts,
        input_ids: Vec<ClientId>,
    ) -> Result<Self, AvssMPCError> {
        if id >= params.n_parties {
            return Err(AvssMPCError::InvalidPartyId);
        }
        let share_gen_avss = RanShaAvssNode::new(
            id,
            params.n_parties,
            params.threshold,
            params.sk_i,
            params.pk_map.clone(),
        )?;

        let triple_gen = TripleGenNode::new(
            id,
            params.n_parties,
            params.threshold,
            params.sk_i,
            params.pk_map.clone(),
        )?;
        let mul_node = Multiply::new(id, params.n_parties, params.threshold)?;
        let input_server = AvssInputServer::new(
            id,
            params.n_parties,
            params.threshold,
            params.instance_id,
            input_ids,
        )?;
        let output_server = AvssOutputServer::new(id, params.n_parties, params.instance_id)?;
        Ok(Self {
            id,
            preprocessing_material: Arc::new(Mutex::new(AvssMPCNodePreprocMaterial::empty())),
            params,
            share_gen_avss,
            triple_gen,
            mul_node,
            input_server,
            output_server,
            counters: SubProtocolCounters::new(),
            #[cfg(feature = "statistics")]
            statistics_counters: std::sync::Arc::new(statistics::NodeStatisticsCounters::default()),
        })
    }

    /// Processes an incoming message.
    async fn process(
        &mut self,
        sender_id: PartyId,
        raw_msg: Vec<u8>,
        net: Arc<N>,
    ) -> Result<(), Self::Error> {
        let wrapped: AvssWrappedMessage =
            wire_format::deserialize_limited(&raw_msg, MAX_MESSAGE_SIZE)?;

        #[cfg(feature = "statistics")]
        {
            self.statistics_counters
                .bytes_received
                .fetch_add(raw_msg.len() as u64, std::sync::atomic::Ordering::Relaxed);
            statistics::record_received(&wrapped, &self.statistics_counters.received);
        }

        // Reject session ids with nonzero reserved bits before any routing or admission
        // decision is made from them: left unchecked, such a value hashes and compares
        // as a distinct session id from its canonical counterpart while every accessor
        // reports the same protocol/round/sub/exec/instance fields, letting a single
        // logical session be re-admitted many times against session-count caps (see
        // `AvssSessionId::is_canonical`).
        if let Some(session_id) = wrapped.non_canonical_session_id() {
            return Err(AvssMPCError::InvalidSessionId(session_id));
        }

        match wrapped {
            AvssWrappedMessage::Rbc(rbc_msg) => {
                if sender_id != rbc_msg.sender_id {
                    return Err(AvssMPCError::InvalidPartyId);
                }
                if rbc_msg.session_id.instance_id() != self.params.instance_id {
                    return Err(AvssMPCError::InstanceIdError(
                        rbc_msg.session_id.instance_id(),
                    ));
                }
                let is_client_input_broadcast = rbc_msg.msg_type.is_dealer_message()
                    && rbc_msg.session_id.calling_protocol() == Some(ProtocolType::Input)
                    && rbc_msg.session_id.exec_id() == 0
                    && rbc_msg.session_id.round_id() == 0;
                if sender_id >= self.params.n_parties && !is_client_input_broadcast {
                    warn!(
                        "Rejecting RBC message: sender {} is not a consensus party id for protocol {:?}",
                        sender_id,
                        rbc_msg.session_id.calling_protocol()
                    );
                    return Err(AvssMPCError::InvalidPartyId);
                }
                if rbc_msg.msg_type.is_dealer_message() {
                    // Only the Input protocol accepts a client as dealer; the membership gate
                    // above already rejected every other sender outside the committee.
                    if is_client_input_broadcast {
                        if sender_id < self.params.n_parties {
                            warn!(
                                "Rejecting client input broadcast: sender {} is a consensus node id, not a client id",
                                sender_id
                            );
                            return Err(AvssMPCError::InvalidPartyId);
                        }
                        if !self.input_server.is_registered_client(sender_id) {
                            warn!(
                                "Rejecting client input broadcast: sender {} is not a registered input client",
                                sender_id
                            );
                            return Err(AvssMPCError::InvalidPartyId);
                        }
                    }
                    let expected_dealer = rbc_msg.session_id.sub_id() as usize;
                    if rbc_msg.sender_id != expected_dealer {
                        warn!(
                            "Rejecting dealer message: 
                            sender {} is not expected dealer {} for session {:?}",
                            rbc_msg.sender_id, expected_dealer, rbc_msg.session_id
                        );
                        return Err(AvssMPCError::InvalidPartyId);
                    }
                }

                match rbc_msg.session_id.calling_protocol() {
                    Some(ProtocolType::Avss) => {
                        self.share_gen_avss
                            .avss
                            .rbc
                            .process(rbc_msg, net.clone())
                            .await?;
                        self.share_gen_avss.avss.drain_rbc_output(net).await?;
                    }
                    Some(ProtocolType::Triple) => {
                        self.triple_gen
                            .avss
                            .rbc
                            .process(rbc_msg, net.clone())
                            .await?;
                        self.triple_gen.avss.drain_rbc_output(net).await?;
                    }
                    Some(ProtocolType::TripleCheck) => {
                        if rbc_msg.payload.len() > MAX_TRIPLE_CHECK_PAYLOAD_BYTES {
                            warn!(
                                "Rejecting TripleCheck message: payload of {} bytes exceeds the maximum of {}",
                                rbc_msg.payload.len(),
                                MAX_TRIPLE_CHECK_PAYLOAD_BYTES
                            );
                            return Err(AvssMPCError::RbcError(RbcError::Internal(format!(
                                "TripleCheck payload of {} bytes exceeds the maximum of {}",
                                rbc_msg.payload.len(),
                                MAX_TRIPLE_CHECK_PAYLOAD_BYTES
                            ))));
                        }
                        self.triple_gen.rbc.process(rbc_msg, net).await?;
                    }
                    Some(ProtocolType::Mul) => {
                        self.mul_node.rbc.process(rbc_msg, net).await?;
                        self.mul_node.drain_rbc_output().await?;
                    }
                    Some(ProtocolType::Input) => {
                        self.input_server.rbc.process(rbc_msg, net).await?;
                        self.input_server.drain_rbc_output().await?;
                    }
                    _ => {
                        warn!(
                            "Unknown protocol ID in session ID: {:?} in RBC",
                            rbc_msg.session_id
                        );
                    }
                }
            }
            AvssWrappedMessage::Avss(_) => {
                warn!("Incorrect message received at process function (Avss)");
            }
            AvssWrappedMessage::Mul(_) => {
                warn!("Incorrect message received at process function (Input)");
            }
            AvssWrappedMessage::Input(_) => {
                warn!("Incorrect message received at process function (Input)");
            }
            AvssWrappedMessage::Output(_) => {
                warn!("Incorrect message received at process function (Output)");
            }
            AvssWrappedMessage::Agreement(agreement_msg) => {
                if sender_id != agreement_msg.claimed_sender() {
                    return Err(AvssMPCError::InvalidPartyId);
                }
                let session_id = agreement_msg.session_id();
                if session_id.instance_id() != self.params.instance_id {
                    return Err(AvssMPCError::InstanceIdError(session_id.instance_id()));
                }
                match session_id.calling_protocol() {
                    Some(ProtocolType::Avss) => {
                        self.share_gen_avss
                            .avss
                            .process_agreement(agreement_msg, net)
                            .await?;
                    }
                    Some(ProtocolType::Triple) => {
                        self.triple_gen
                            .avss
                            .process_agreement(agreement_msg, net)
                            .await?;
                    }
                    _ => {
                        warn!(
                            "Unknown protocol ID in session ID: {:?} in Agreement",
                            session_id
                        );
                    }
                }
            }
        }

        Ok(())
    }

    /// Multiplies two Feldman verifiable Shamir shares.
    async fn mul(
        &mut self,
        x: Vec<FeldmanShamirShare<F, G>>,
        y: Vec<FeldmanShamirShare<F, G>>,
        network: Arc<N>,
    ) -> Result<Vec<FeldmanShamirShare<F, G>>, Self::Error>
    where
        N: 'async_trait,
    {
        if x.len() != y.len() {
            return Err(AvssMPCError::InvalidInput(
                "multiplication input lengths must match".to_string(),
            ));
        }

        let (no_triples, _) = {
            let store = self.preprocessing_material.lock().await;
            store.len()
        };
        if no_triples < x.len() {
            // Replenish for the actual online batch, even when it is larger than
            // the pool target supplied at setup.
            self.params.n_triples = self.params.n_triples.max(x.len());
            let mut rng = StdRng::from_rng(OsRng).unwrap();
            self.run_preprocessing(network.clone(), &mut rng).await?;
        }

        // Extract the preprocessing triple.
        let beaver_triples = self
            .preprocessing_material
            .lock()
            .await
            .take_triples(x.len())?;

        let mut output = Vec::with_capacity(x.len());
        for ((x_batch, y_batch), triple_batch) in x
            .chunks(MAX_AVSS_BATCH_SIZE)
            .zip(y.chunks(MAX_AVSS_BATCH_SIZE))
            .zip(beaver_triples.chunks(MAX_AVSS_BATCH_SIZE))
        {
            let session_id = AvssSessionId::new(
                ProtocolType::Mul,
                AvssSessionId::pack_slot(self.counters.mul_counter.get_next().await?, 0, 0),
                self.params.instance_id,
            );

            self.mul_node
                .init(
                    session_id,
                    x_batch.to_vec(),
                    y_batch.to_vec(),
                    triple_batch.to_vec(),
                    network.clone(),
                )
                .await?;
            let batch_result = self
                .mul_node
                .wait_for_result(session_id, self.params.timeout)
                .await;

            if !self.mul_node.clear_store(session_id).await {
                warn!(
                    ?session_id,
                    "failed to clear completed AVSS multiplication protocol state"
                );
            }

            let mut batch_output = batch_result?;
            output.append(&mut batch_output);
        }
        Ok(output)
    }

    /// Generates a random element.
    async fn rand(&mut self, network: Arc<N>) -> Result<FeldmanShamirShare<F, G>, Self::Error> {
        let no_rand = {
            let store = self.preprocessing_material.lock().await;
            store.len()
        };
        if no_rand.1 == 0 {
            self.params.n_v_random_shares = self.params.n_v_random_shares.max(1);
            let mut rng = StdRng::from_rng(OsRng).unwrap();
            self.run_preprocessing(network.clone(), &mut rng).await?;
        }
        // Extract the preprocessing triple.
        let rand_value = self
            .preprocessing_material
            .lock()
            .await
            .take_v_random_shares(1)?;
        Ok(rand_value[0].clone())
    }
}

#[async_trait]
impl<F, R, N, C> PreprocessingMPCProtocol<F, FeldmanShamirShare<F, C>, N> for AvssMPCNode<F, R, C>
where
    N: Network + Send + Sync + 'static,
    F: PrimeField,
    R: RBC<Id = AvssSessionId>,
    C: CurveGroup<ScalarField = F>,
{
    async fn run_preprocessing<G>(
        &mut self,
        network: Arc<N>,
        rng: &mut G,
    ) -> Result<(), Self::Error>
    where
        N: 'async_trait,
        G: Rng + Send,
    {
        // Get how many triples and random shares are already available
        let (no_of_triples_avail, no_of_random_shares_avail) = {
            let store = self.preprocessing_material.lock().await;
            store.len()
        };

        // Generate the exact pool shortfall. Triple generation itself is
        // vectorized and does not require a multiple of the party count.
        let total_triples_to_generate = self.params.n_triples.saturating_sub(no_of_triples_avail);
        // Every real triple needs its own dedicated, single-use sacrifice triple for the
        // post-generation correctness check (gen_triple's Step 4) — a sacrifice shared
        // across multiple candidates would let their `a`/`b` values be correlated via the
        // shared mask, so this cannot be amortized below 1-to-1. That doubles the (a,b)
        // random-share requirement.
        let random_pool_shortfall = self
            .params
            .n_v_random_shares
            .saturating_sub(no_of_random_shares_avail);
        let total_random_shares_to_generate = random_pool_shortfall
            .checked_add(
                total_triples_to_generate
                    .checked_mul(2)
                    .and_then(|v| v.checked_mul(2))
                    .ok_or(AvssMPCError::LimitError)?,
            )
            .ok_or(AvssMPCError::LimitError)?;

        if total_triples_to_generate == 0 && total_random_shares_to_generate == 0 {
            info!("There are enough Random shares and Beaver triples");
            return Ok(());
        } else {
            // ------------------------
            // Step 1. Ensure random shares
            // ------------------------
            self.ensure_v_random_shares(network.clone(), rng, total_random_shares_to_generate)
                .await?;
            info!("Random share generation done");

            // ------------------------
            // Step 2. Generate triples
            // ------------------------

            // Take random shares for triples
            let random_shares_a = self
                .preprocessing_material
                .lock()
                .await
                .take_v_random_shares(total_triples_to_generate)?;
            let random_shares_b = self
                .preprocessing_material
                .lock()
                .await
                .take_v_random_shares(total_triples_to_generate)?;
            // One dedicated, single-use sacrifice (a,b) pair per real triple (see
            // `TripleGenNode::gen_triple`'s sacrifice check — this cannot be amortized
            // to fewer than 1-to-1 without correlating candidates' masks).
            let sacrifice_shares_a = self
                .preprocessing_material
                .lock()
                .await
                .take_v_random_shares(total_triples_to_generate)?;
            let sacrifice_shares_b = self
                .preprocessing_material
                .lock()
                .await
                .take_v_random_shares(total_triples_to_generate)?;

            let a_chunks = random_shares_a.chunks(MAX_AVSS_BATCH_SIZE);
            let b_chunks = random_shares_b.chunks(MAX_AVSS_BATCH_SIZE);
            let sacrifice_a_chunks = sacrifice_shares_a.chunks(MAX_AVSS_BATCH_SIZE);
            let sacrifice_b_chunks = sacrifice_shares_b.chunks(MAX_AVSS_BATCH_SIZE);

            for (a, b, sacrifice_a, sacrifice_b) in
                itertools::izip!(a_chunks, b_chunks, sacrifice_a_chunks, sacrifice_b_chunks)
            {
                let triple_counter = self.counters.triple_counter.get_next().await?;
                let sessionid = AvssSessionId::new(
                    ProtocolType::Triple,
                    AvssSessionId::pack_slot(triple_counter, 0, 0),
                    self.params.instance_id,
                );
                let mut a_batch = a.to_vec();
                a_batch.extend_from_slice(sacrifice_a);
                let mut b_batch = b.to_vec();
                b_batch.extend_from_slice(sacrifice_b);

                let result = self
                    .triple_gen
                    .gen_triple(sessionid, a_batch, b_batch, rng, network.clone())
                    .await;

                if !self.triple_gen.clear_store(sessionid).await {
                    warn!(
                        ?sessionid,
                        "failed to clear AVSS triple generation protocol state"
                    );
                }

                // ------------------------
                // Step 4. Collect triples
                // ------------------------
                {
                    self.preprocessing_material
                        .lock()
                        .await
                        .add(Some(result?), None);
                }
            }
        }
        Ok(())
    }
}

impl<F, R, C> AvssMPCNode<F, R, C>
where
    F: PrimeField,
    R: RBC<Id = AvssSessionId>,
    C: CurveGroup<ScalarField = F>,
{
    async fn ensure_v_random_shares<G, N>(
        &mut self,
        network: Arc<N>,
        rng: &mut G,
        needed: usize,
    ) -> Result<(), AvssMPCError>
    where
        N: Network + Send + Sync + 'static,
        G: Rng + Send,
    {
        if needed == 0 {
            return Ok(());
        }

        // One vectorized AVSS round produces `n - 2t` random sharings for
        // every secret dealt by each party.
        let outputs_per_secret = self.params.n_parties - 2 * self.params.threshold;
        let mut dealer_secrets_remaining = needed.div_ceil(outputs_per_secret);
        while dealer_secrets_remaining > 0 {
            let dealer_batch_size = dealer_secrets_remaining.min(MAX_AVSS_BATCH_SIZE);
            let exec_id = self.counters.ran_sha_avss_counter.get_next().await?;
            let sessionid = AvssSessionId::new(
                ProtocolType::Avss,
                AvssSessionId::pack_slot(exec_id, 0, 0),
                self.params.instance_id,
            );

            self.share_gen_avss
                .init_batch(sessionid, dealer_batch_size, rng, network.clone())
                .await?;
            let result = self
                .share_gen_avss
                .wait_for_result(sessionid, self.params.timeout)
                .await;

            if !self.share_gen_avss.clear_store(sessionid).await {
                warn!(
                    ?sessionid,
                    "failed to clear completed AVSS share generation protocol state"
                );
            }

            self.preprocessing_material
                .lock()
                .await
                .add(None, Some(result?));

            dealer_secrets_remaining -= dealer_batch_size;
        }
        Ok(())
    }
}

/// Wrapper for a AVSS message.
#[derive(Serialize, Deserialize, Debug)]
pub enum AvssWrappedMessage {
    Rbc(Msg<AvssSessionId>),
    Avss(AvssMessage<AvssSessionId>),
    Mul(MultMessage),
    Input(AvssInputMessage),
    Output(AvssOutputMessage),
    Agreement(AvssAgreementMessage<AvssSessionId>),
}

impl AvssWrappedMessage {
    /// Wraps an RBC message.
    pub fn rbc_wrap(msg: Msg<AvssSessionId>) -> Result<Vec<u8>, RbcError> {
        let wrapped = AvssWrappedMessage::Rbc(msg);
        Ok(wire_format::serialize(&wrapped)?)
    }

    /// Wraps an AVSS message.
    pub fn avss_wrap(msg: AvssMessage<AvssSessionId>) -> Result<Vec<u8>, RbcError> {
        let wrapped = AvssWrappedMessage::Avss(msg);
        Ok(wire_format::serialize(&wrapped)?)
    }

    /// Wraps an AVSS OK/READY/Reveal agreement message.
    pub fn agreement_wrap(msg: AvssAgreementMessage<AvssSessionId>) -> Result<Vec<u8>, RbcError> {
        let wrapped = AvssWrappedMessage::Agreement(msg);
        Ok(wire_format::serialize(&wrapped)?)
    }

    /// Returns the message's session id when it is a non-canonical alias that must be rejected
    /// before routing or admission (see [`AvssSessionId::is_canonical`]). `Input`/`Output` carry
    /// no session id — theirs is rebuilt locally from `instance_id`.
    pub fn non_canonical_session_id(&self) -> Option<AvssSessionId> {
        let session_id = match self {
            AvssWrappedMessage::Rbc(m) => m.session_id,
            AvssWrappedMessage::Avss(m) => m.session_id,
            AvssWrappedMessage::Mul(m) => m.session_id,
            AvssWrappedMessage::Agreement(m) => m.session_id(),
            AvssWrappedMessage::Input(_) | AvssWrappedMessage::Output(_) => return None,
        };

        (!session_id.is_canonical()).then_some(session_id)
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ProtocolType {
    None = 0,
    Rbc = 1,
    Avss = 2,
    Triple = 3,
    Mul = 4,
    Input = 5,
    Output = 6,
    TripleCheck = 7,
}

impl ProtocolTag for ProtocolType {
    #[inline]
    fn to_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Rbc),
            2 => Some(Self::Avss),
            3 => Some(Self::Triple),
            4 => Some(Self::Mul),
            5 => Some(Self::Input),
            6 => Some(Self::Output),
            7 => Some(Self::TripleCheck),

            _ => None,
        }
    }
}

#[derive(PartialOrd, Ord, Clone, Serialize, Deserialize, Copy, PartialEq, Eq, Hash)]
pub struct AvssSessionId(u128);

impl fmt::Debug for AvssSessionId {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        let caller = ((self.0 >> 112) & 0xFF) as u8;
        let slot = self.slot();
        let instance_id = self.instance_id();

        write!(
            f,
            "[caller={},slot_id={},instance_id={}]",
            caller, slot, instance_id
        )
    }
}
impl ProtocolSessionId for AvssSessionId {
    type Protocol = ProtocolType;

    /// `slot` is the 80-bit field (round|sub|exec) produced by [`AvssSessionId::pack_slot`].
    fn new(protocol: ProtocolType, slot: u128, instance_id: u32) -> Self {
        let slot_mask: u128 = (1u128 << 80) - 1; // round+sub+exec = 8+8+64 bits
        let value = (((protocol as u128) & 0xFF) << 112)
            | (((slot & slot_mask) as u128) << 32)
            | (instance_id as u128);

        AvssSessionId(value)
    }

    fn calling_protocol(self) -> Option<ProtocolType> {
        let val = ((self.0 >> 112) & 0xFF) as u8;
        ProtocolType::from_u8(val)
    }

    fn slot(self) -> u128 {
        (self.0 >> 32) & ((1u128 << 80) - 1)
    }

    fn dealer_id(self) -> u8 {
        self.sub_id()
    }

    fn instance_id(self) -> u32 {
        self.0 as u32
    }

    fn as_u128(self) -> u128 {
        self.0
    }
    /// # Safety
    /// Caller must ensure the raw value is well-formed.
    unsafe fn from_u128(id: u128) -> Self {
        AvssSessionId(id)
    }
}
impl AvssSessionId {
    /// Execution id — widened to 64 bits (bits 48..112) so back-to-back sessions do not wrap.
    pub fn exec_id(self) -> u64 {
        (self.0 >> 48) as u64
    }

    pub fn sub_id(self) -> u8 {
        ((self.0 >> 40) & 0xFF) as u8
    }

    pub fn round_id(self) -> u8 {
        ((self.0 >> 32) & 0xFF) as u8
    }

    /// Pack the flexible field: exec_id at the top of the 80-bit slot, sub_id and round_id below.
    #[inline]
    pub fn pack_slot(exec_id: u64, sub_id: u8, round_id: u8) -> u128 {
        ((exec_id as u128) << 16) | ((sub_id as u128) << 8) | (round_id as u128)
    }

    /// Rejects aliases of an otherwise-identical session id that differ only in the reserved
    /// bits (120..128). Those bits are never set by [`AvssSessionId::new`] and never read by any
    /// accessor, but `AvssSessionId` derives `Eq`/`Hash`/`Serialize` over the raw `u128` — so an
    /// attacker-supplied value with a nonzero reserved byte hashes and compares as a distinct
    /// session id while presenting identical protocol/round/sub/exec/instance fields to every
    /// check. Call this on every session id that arrives over the network, before it is used for
    /// routing or admission.
    pub fn is_canonical(self) -> bool {
        (self.0 >> 120) == 0
    }
}

pub fn deser_bounded_feldman_vec<F, G>(
    r: &mut &[u8],
    max_outer: usize,
    max_commitments: usize,
) -> Result<Vec<FeldmanShamirShare<F, G>>, SerializationError>
where
    F: FftField,
    G: CurveGroup<ScalarField = F>,
{
    if r.len() < 8 {
        return Err(SerializationError::InvalidData);
    }
    let (head, tail) = r.split_at(8);
    let len = u64::from_le_bytes(head.try_into().unwrap());
    if len > max_outer as u64 {
        return Err(SerializationError::InvalidData);
    }
    let len = len as usize;
    *r = tail;
    (0..len)
        .map(|_| {
            let feldmanshare = Shamirshare::<F>::deserialize_compressed(&mut *r)?;
            let commitments = deser_bounded_vec::<G>(r, max_commitments)?;
            Ok(FeldmanShamirShare {
                feldmanshare,
                commitments,
            })
        })
        .collect()
}

#[cfg(test)]
mod avss_session_id_tests {
    use super::*;

    #[test]
    fn test_avss_session_id_canonicality() {
        let session_id = AvssSessionId::new(
            ProtocolType::Input,
            AvssSessionId::pack_slot(0, 3, 0),
            0xDEADBEEF,
        );
        assert!(session_id.is_canonical());

        // Every one of the 256 reserved-byte values aliases the same protocol/round/sub/exec/
        // instance fields as `session_id` while being a distinct `u128`, hash, and equality key.
        // Only the all-zero reserved byte (already covered above) is canonical.
        for reserved in 1..=u8::MAX {
            let alias = unsafe {
                AvssSessionId::from_u128(session_id.as_u128() | ((reserved as u128) << 120))
            };
            assert_ne!(alias.as_u128(), session_id.as_u128());
            assert_ne!(alias, session_id);
            assert_eq!(alias.calling_protocol(), session_id.calling_protocol());
            assert_eq!(alias.exec_id(), session_id.exec_id());
            assert_eq!(alias.sub_id(), session_id.sub_id());
            assert_eq!(alias.round_id(), session_id.round_id());
            assert_eq!(alias.instance_id(), session_id.instance_id());
            assert!(!alias.is_canonical());
        }
    }
}
