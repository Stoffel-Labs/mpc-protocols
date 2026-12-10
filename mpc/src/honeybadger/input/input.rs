use crate::common::rbc::RbcError;
use crate::common::wire_format;
use crate::common::{ProtocolSessionId, SecretSharingScheme, RBC};
use crate::honeybadger::input::InputError;
use crate::honeybadger::input::InputMessage;
use crate::honeybadger::robust_interpolate::robust_interpolate::RobustShare;
use crate::honeybadger::robust_interpolate::InterpolateError;
use crate::honeybadger::{ProtocolType, SessionId, WrappedMessage, MAX_MESSAGE_SIZE};
use ark_ff::FftField;
use ark_serialize::CanonicalSerialize;
use std::collections::HashMap;
use std::sync::Arc;
use stoffelnet::network_utils::{ClientId, Network, PartyId};
use tokio::{
    sync::{
        watch::{channel, Receiver, Sender},
        Mutex,
    },
    time::{timeout, Duration},
};
use tracing::{info, warn};

const MAX_INPUT_ELEMENTS: u64 = 65_536;

/// In the beginning of an MPC calculation, each node has to obtain a share of all clients' inputs.
/// This happens via the mechanism described in Section 4.1 in the paper: given one random sharing
/// per client input,
///   1. at least `2t+1` nodes send their random share to the respective client,
///   2. once `2t+1` shares received, the client reconstructs the random values per input and
///      broadcasts the input plus the random value to all nodes via RBC,
///   3. each server receives that masked value and subtracts their respective random share to
///      obtain a share of the input
///
///   InputServer                                            InputClient     
///                                                                          
/// ┌──────────────────────────┐ one random share per input                  
/// │         init             │ ─────────────────────────► ┌──────────────────┐
/// │                          │                            │ init_handler     │
/// │store local random shares;│                            │                  │
/// │if input_handler not      │                            │if broadcast has  │
/// │called, send them to the  │                            │not happened yet  │
/// │client (1);               │                            │and reconstruction│
/// │if input_handler called,  │                            │succeeds, then    │
/// │calculate input shares (3)│                            │broadcast masked  │
/// │                          │                            │inputs (2)        │
/// └──────────────────────────┘                            │                  │
///      ┌─────────────────────┐                            │                  │
///      │ input_handler       │   broadcast masked inputs  │                  │
///      │                     │  ◄───────────────────────  └──────────────────┘
///      │store masked inputs; │                     
///      │if init called,      │
///      │calculate input      │                         
///      │shares (3)           │
///      └─────────────────────┘                                          
///                   
///
/// Synchronization between the accesses to random shares or masked inputs and the notification
/// that all expected input shares have been received is implemented using a `tokio::sync::watch`
/// channel.
///
/// Each client with an input is expected to send it in time, otherwise the computation cannot
/// proceed.
///
/// The sending of random shares to clients does not use session IDs, since it only occurs once
/// before the computation has started. The RBC call to send masked inputs uses the session ID
///   `[caller=Input, exec=0, sub=client ID, round=0, instance=instance ID]`
/// The exec ID can be a constant `0`, since RBC for the input subprotocol is only called once.

#[derive(PartialEq, Clone, Debug)]
pub enum InputType {
    Empty,
    RandomShares,
    MaskedInputs,
    InputShares,
}

#[derive(Clone, Debug)]
pub struct InputServer<F: FftField, R: RBC> {
    pub id: usize,
    pub n: usize,
    pub instance_id: u32,
    pub rbc: R,
    pub rbc_output: Arc<Mutex<tokio::sync::mpsc::Receiver<SessionId>>>,
    status_sender: Sender<HashMap<ClientId, (InputType, Vec<RobustShare<F>>)>>,
    pub status_receiver: Receiver<HashMap<ClientId, (InputType, Vec<RobustShare<F>>)>>,
}

fn calculate_input_shares<F: FftField>(
    masked_inputs: &[RobustShare<F>],
    random_shares: &Vec<RobustShare<F>>,
) -> Vec<RobustShare<F>> {
    masked_inputs
        .iter()
        .zip(random_shares)
        .map(|(masked_input, random_share)| {
            // masked inputs become input shares
            RobustShare::new(
                masked_input.share[0] - random_share.share[0],
                random_share.id,
                random_share.degree,
            )
        })
        .collect()
}

impl<F: FftField, R: RBC<Id = SessionId>> InputServer<F, R> {
    pub fn new(
        id: usize,
        n: usize,
        t: usize,
        instance_id: u32,
        input_ids: Vec<ClientId>,
    ) -> Result<Self, InputError> {
        if let Some(&overlapping) = input_ids
            .iter()
            .find(|&&cid| cid < n || cid > u8::MAX as usize)
        {
            return Err(InputError::InvalidClientId(overlapping, n));
        }
        let (rbc_sender, rbc_receiver) = tokio::sync::mpsc::channel(200);
        let rbc = R::new(
            id,
            n,
            t,
            t + 1,
            rbc_sender,
            Arc::new(WrappedMessage::rbc_wrap),
        )?;
        let (status_sender, status_receiver) = channel(
            input_ids
                .into_iter()
                .map(|id| (id, (InputType::Empty, vec![])))
                .collect(),
        );

        Ok(Self {
            id,
            n,
            instance_id,
            rbc,
            rbc_output: Arc::new(Mutex::new(rbc_receiver)),
            status_sender,
            status_receiver,
        })
    }

    pub async fn drain_rbc_output(&mut self) -> Result<(), InputError> {
        loop {
            let id = {
                let mut rx = self.rbc_output.lock().await;
                match rx.try_recv() {
                    Ok(id) => id,
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                        return Err(InputError::Abort);
                    }
                }
            };

            let output = match self.rbc.get_store(id).await {
                Ok(output) => output,
                // Stale completion for a session already drained and retired — not an error.
                Err(RbcError::Internal(m)) if m.contains("does not exist") => continue,
                Err(e) => {
                    self.rbc.clear_session(id).await;
                    return Err(e.into());
                }
            };
            let msg: InputMessage =
                match wire_format::deserialize_limited(&output, MAX_MESSAGE_SIZE) {
                    Ok(msg) => msg,
                    Err(e) => {
                        self.rbc.clear_session(id).await;
                        return Err(e.into());
                    }
                };
            let authenticated_sender = id.sub_id() as usize;
            if msg.sender_id != authenticated_sender {
                warn!(
                    "Dropping RBC output: inner sender_id {} does not match session sub_id {}",
                    msg.sender_id, authenticated_sender
                );
                self.rbc.clear_session(id).await;
                continue;
            }
            let handler_result = self.input_handler(authenticated_sender, msg.payload).await;
            self.rbc.clear_session(id).await;
            handler_result?;
        }
        Ok(())
    }
    /// Called by each server to send its share of `r_i` to the client.
    pub async fn init<N: Network>(
        &mut self,
        client_id: usize,
        shares: Vec<RobustShare<F>>,
        input_len: usize,
        net: Arc<N>,
    ) -> Result<(), InputError> {
        if shares.len() != input_len {
            return Err(InputError::InvalidInput(
                "Incorrect number of shares".to_string(),
            ));
        }

        let mut send_over_network = false;
        let mut already_rand_shares = false;
        let mut unknown_client = false;
        let mut invalid_length = false;

        self.status_sender.send_if_modified(|status| {
            match status.get(&client_id) {
                Some((InputType::RandomShares | InputType::InputShares, _)) => {
                    already_rand_shares = true;
                    false
                }
                Some((InputType::MaskedInputs, masked_inputs)) => {
                    if masked_inputs.len() != shares.len() {
                        invalid_length = true;
                        return false;
                    }
                    let input_shares = calculate_input_shares(masked_inputs, &shares);

                    status.insert(client_id, (InputType::InputShares, input_shares));
                    info!("Calculated inputs for client {}", client_id);

                    true
                }
                Some((InputType::Empty, _)) => {
                    // update status before sending via network!
                    status.insert(client_id, (InputType::RandomShares, shares.clone()));
                    info!("Stored local mask shares for client {}", client_id);

                    send_over_network = true;
                    true
                }
                None => {
                    unknown_client = true;
                    false
                }
            }
        });

        if invalid_length {
            return Err(InputError::InvalidInput(
                "Mismatch in masked input and share length".to_string(),
            ));
        }
        if unknown_client {
            return Err(InputError::InvalidInput(
                "Unknown client {client_id}".to_string(),
            ));
        }
        if already_rand_shares {
            return Err(InputError::Duplicate(format!(
                "random shares already obtained for client {}",
                client_id
            )));
        }
        if send_over_network {
            let mut payload = Vec::new();
            shares.serialize_compressed(&mut payload)?;
            let msg = InputMessage::new(self.id, self.instance_id, payload);
            let wrapped = WrappedMessage::Input(msg);
            let bytes = wire_format::serialize(&wrapped)?;
            net.send_to_client(client_id, &bytes).await?;
            info!("Server {} sent MaskShare to client {}", self.id, client_id);
        }

        Ok(())
    }

    /// Called by each server: receives masked m_i, subtracts r_i to get share of m_i.
    pub async fn input_handler(
        &mut self,
        sender_id: PartyId,
        payload: Vec<u8>,
    ) -> Result<(), InputError> {
        //handler for server
        //accepts the m+r values and then subtracts the r' local share from it to get m' shares
        // and stores it
        info!(
            "Server {} received MaskedInput from client {}",
            self.id, sender_id
        );

        let masked_inputs_as_shares: Vec<RobustShare<F>> = {
            if payload.len() < 8 {
                return Err(InputError::InvalidInput("Payload too short".to_string()));
            }
            let declared_len = u64::from_le_bytes(payload[..8].try_into().unwrap());
            if declared_len > MAX_INPUT_ELEMENTS {
                return Err(InputError::InvalidInput(
                    "Declared input length exceeds maximum".to_string(),
                ));
            }
            let masked_inputs: Vec<F> =
                ark_serialize::CanonicalDeserialize::deserialize_compressed(payload.as_slice())?;
            masked_inputs
                .iter()
                .map(|m| RobustShare::new(*m, 0, 0))
                .collect()
        };

        let mut unknown_client = false;
        let mut already_masked_inputs = false;
        let mut invalid_length = false;

        self.status_sender
            .send_if_modified(|status| match status.get(&sender_id) {
                Some((InputType::MaskedInputs | InputType::InputShares, _)) => {
                    already_masked_inputs = true;
                    false
                }
                Some((InputType::RandomShares, random_shares)) => {
                    if masked_inputs_as_shares.len() != random_shares.len() {
                        invalid_length = true;
                        return false;
                    }
                    let input_shares =
                        calculate_input_shares(&masked_inputs_as_shares, random_shares);

                    status.insert(sender_id, (InputType::InputShares, input_shares));
                    info!(
                        "Server {} stored input shares from client {}",
                        self.id, sender_id
                    );

                    true
                }
                Some((InputType::Empty, _)) => {
                    status.insert(
                        sender_id,
                        (InputType::MaskedInputs, masked_inputs_as_shares),
                    );
                    info!(
                        "Server {} stored masked inputs from client {}",
                        self.id, sender_id
                    );

                    true
                }
                None => {
                    unknown_client = true;
                    false
                }
            });
        if invalid_length {
            return Err(InputError::InvalidInput(
                "Mismatch in masked input and share length".to_string(),
            ));
        }
        if already_masked_inputs {
            return Err(InputError::Duplicate(format!(
                "Server {} already received masked inputs from {}",
                self.id, sender_id
            )));
        }
        if unknown_client {
            return Err(InputError::InvalidInput(
                "Unknown client {client_id}".to_string(),
            ));
        }

        Ok(())
    }

    pub async fn wait_for_all_inputs(
        &mut self,
        duration: Duration,
    ) -> Result<HashMap<ClientId, Vec<RobustShare<F>>>, InputError> {
        let status_future = self.status_receiver.wait_for(|statuses| {
            statuses
                .iter()
                .map(|(_, (status, _))| status)
                .all(|status| *status == InputType::InputShares)
        });

        match timeout(duration, status_future).await {
            Err(elapsed_err) => Err(InputError::Timeout(elapsed_err)),
            Ok(Err(recv_err)) => Err(InputError::WaitingError(recv_err)),
            Ok(Ok(statuses)) => {
                info!("Server {} has inputs from all clients", self.id);
                let input_shares = statuses
                    .iter()
                    .map(|(id, (_, shares))| (*id, shares.clone()))
                    .collect();

                Ok(input_shares)
            }
        }
    }
}

pub struct InputClientData<F: FftField, R: RBC> {
    pub rbc: R,
    pub inputs: Vec<F>,
    pub rbc_done: bool,
    pub received_shares: HashMap<usize, Vec<RobustShare<F>>>,
}

pub struct InputClient<F: FftField, R: RBC> {
    pub client_id: usize,
    pub n: usize,
    pub t: usize,
    pub instance_id: u32,
    pub client_data: Arc<Mutex<InputClientData<F, R>>>,
}

// implement manually because derive(Clone) requires R: Clone, which is not needed at all
impl<F: FftField, R: RBC> Clone for InputClient<F, R> {
    fn clone(&self) -> Self {
        Self {
            client_id: self.client_id,
            n: self.n,
            t: self.t,
            instance_id: self.instance_id,
            client_data: Arc::clone(&self.client_data),
        }
    }
}

impl<F: FftField, R: RBC<Id = SessionId>> InputClient<F, R> {
    pub fn new(
        id: usize,
        n: usize,
        t: usize,
        instance_id: u32,
        inputs: Vec<F>,
    ) -> Result<Self, InputError> {
        let (rbc_sender, _) = tokio::sync::mpsc::channel(200);
        let rbc = R::new(
            id,
            n,
            t,
            t + 1,
            rbc_sender,
            Arc::new(WrappedMessage::rbc_wrap),
        )?;
        Ok(Self {
            client_id: id,
            n,
            t,
            instance_id,
            client_data: Arc::new(Mutex::new(InputClientData::<F, R> {
                rbc,
                inputs,
                received_shares: HashMap::new(),
                rbc_done: false,
            })),
        })
    }

    async fn init_handler<N: Network + Send + Sync>(
        &self,
        msg: InputMessage,
        net: Arc<N>,
    ) -> Result<(), InputError> {
        let mut d = self.client_data.lock().await;
        let input_len = d.inputs.len();

        if msg.payload.len() < 8 {
            return Err(InputError::InvalidInput("Payload too short".to_string()));
        }
        let declared_len = u64::from_le_bytes(msg.payload[..8].try_into().unwrap());
        if declared_len != input_len as u64 {
            return Err(InputError::InvalidInput(
                "Mismatch in input and share length".to_string(),
            ));
        }

        let mut shares: Vec<RobustShare<F>> =
            ark_serialize::CanonicalDeserialize::deserialize_compressed(msg.payload.as_slice())?;
        if !shares.iter().all(|s| s.id == msg.sender_id) {
            return Err(InputError::InvalidInput(
                "Share ID does not match authenticated sender".into(),
            ));
        }
        for share in &mut shares {
            share.id = msg.sender_id;
            if share.degree != self.t {
                return Err(InputError::InvalidInput("Invalid share degree".to_string()));
            }
        }

        // happens if less than `n` messages were sufficient for reconstruction
        if d.rbc_done {
            return Ok(());
        }

        if d.received_shares.contains_key(&msg.sender_id) {
            return Err(InputError::Duplicate(format!(
                "Already random shares received from {}",
                msg.sender_id
            )));
        }
        if d.received_shares.len() == self.n {
            return Err(InputError::InvalidInput(format!(
                "Cannot receive from more than {} parties",
                self.n
            )));
        }
        d.received_shares.insert(msg.sender_id, shares.clone());
        info!(
            "Client {} received MaskShare from server {}",
            self.client_id, msg.sender_id
        );

        let mut r_shares = vec![vec![]; input_len];
        let mut masks = vec![];
        let mut output = vec![];
        if d.received_shares.len() >= 2 * self.t + 1 {
            info!("Received enough shares to reconstruct");
            for (_, r_share) in d.received_shares.iter() {
                for i in 0..input_len {
                    r_shares[i].push(r_share[i].clone());
                }
            }
            for recon in r_shares {
                let secret = match RobustShare::recover_secret(&recon, self.n, self.t) {
                    Ok(secret) => secret,
                    // OEC needs degree+t+2 shares before it can correct even one error, so a bad
                    // share makes this fail routinely at the quorum. Leave the input unresolved
                    // so the next arriving share retries, rather than failing on what may be an
                    // honest sender's message. Mirrors OutputClient::output_handler's identical
                    // quorum guard.
                    Err(InterpolateError::DecodingError(_)) if d.received_shares.len() < self.n => {
                        return Ok(());
                    }
                    Err(e) => return Err(e.into()),
                };
                masks.push(secret.1);
            }

            for (i, r) in masks.iter().enumerate() {
                output.push(d.inputs[i] + r);
            }

            let mut payload = Vec::new();
            output.serialize_compressed(&mut payload)?;
            let msg = InputMessage::new(self.client_id, self.instance_id, payload);
            let bytes = wire_format::serialize(&msg)?;

            //Broadcast to servers
            let sessionid = SessionId::new(
                ProtocolType::Input,
                SessionId::pack_slot(
                    0, // subprotocol ID not needed because only called once
                    self.client_id as u8,
                    0,
                ),
                self.instance_id,
            );

            d.rbc.init(bytes, sessionid, net).await?;
            d.rbc_done = true;
            info!(
                "Client {} initialized broadcasting of masked input to all servers",
                self.client_id
            );
        }

        Ok(())
    }

    /// Process any message (used for both client and server roles).
    ///
    /// `authenticated_sender_id` must come from the transport layer, not from the message
    /// itself, since `InputMessage::sender_id` is self-reported and otherwise unverified.
    pub async fn process<N: Network + Send + Sync>(
        &mut self,
        authenticated_sender_id: usize,
        msg: InputMessage,
        net: Arc<N>,
    ) -> Result<(), InputError> {
        if msg.instance_id != self.instance_id {
            return Err(InputError::InvalidInput(
                "Input message belongs to a different execution".into(),
            ));
        }
        if authenticated_sender_id != msg.sender_id {
            return Err(InputError::InvalidInput(
                "Input sender does not match authenticated peer".into(),
            ));
        }
        if authenticated_sender_id >= self.n {
            return Err(InputError::InvalidInput(
                "Authenticated sender is not an MPC committee member".into(),
            ));
        }
        self.init_handler(msg, net).await
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{
        common::{rbc::rbc::Avid, SecretSharingScheme},
        honeybadger::{robust_interpolate::robust_interpolate::RobustShare, WrappedMessage},
    };
    use ark_bls12_381::Fr;
    use ark_std::{test_rng, UniformRand};
    use stoffelmpc_network::fake_network::{
        FakeInnerNetwork, FakeNetwork, FakeNetworkConfig, SenderId,
    };
    use tokio::{
        sync::mpsc,
        time::{sleep, Duration},
    };

    pub fn fan_in_inboxes(
        inboxes: Vec<(SenderId, tokio::sync::mpsc::Receiver<Vec<u8>>)>,
    ) -> tokio::sync::mpsc::Receiver<(SenderId, Vec<u8>)> {
        let (tx, rx) = mpsc::channel(300);

        for (sender, mut rx_i) in inboxes {
            let tx_i = tx.clone();
            tokio::spawn(async move {
                while let Some(msg) = rx_i.recv().await {
                    let _ = tx_i.send((sender, msg)).await;
                }
            });
        }

        rx
    }
    /// `2t+1` nodes send random shares to the client, which reconstructs the random value and
    /// broadcasts the masked input. Some node, which is not one of the `2t+1` has not sent its
    /// A bad share at the exact 2t+1 reconstruction quorum must not fail the honest message that
    /// completes it — OEC needs degree+t+2 shares before it can correct even one error, so
    /// reconstruction at the bare quorum routinely hits `DecodingError` whenever one of the held
    /// shares is corrupted. Mirrors `OutputClient`'s `output_survives_bad_share_at_quorum`, which
    /// already has this exact guard; this one was missing it.
    #[tokio::test]
    async fn input_client_survives_bad_share_at_quorum() {
        let (n, t) = (5, 1);
        let mut rng = test_rng();

        let config = FakeNetworkConfig::new(500);
        let (net, _receivers, _client_recv_map) = FakeInnerNetwork::new(n, Some(vec![7]), config);
        let client_network: Arc<FakeNetwork> = Arc::new(FakeNetwork::new_client(7, net.clone()));

        let mut client =
            InputClient::<Fr, Avid<SessionId>>::new(7, n, t, 0, vec![Fr::from(10u64)]).unwrap();

        let rand_secret = Fr::rand(&mut rng);
        let shares_vec = RobustShare::compute_shares(rand_secret, n, t, None, &mut rng).unwrap();

        let msg_from = |share: RobustShare<Fr>, from: usize| {
            let mut payload = Vec::new();
            vec![share].serialize_compressed(&mut payload).unwrap();
            crate::honeybadger::input::InputMessage::new(from, 0, payload)
        };

        // Party 1 is Byzantine: right id, corrupted value.
        let mut bad = shares_vec[1].clone();
        bad.share[0] += Fr::from(1u64);

        client
            .process(
                0,
                msg_from(shares_vec[0].clone(), 0),
                client_network.clone(),
            )
            .await
            .unwrap();
        client
            .process(1, msg_from(bad, 1), client_network.clone())
            .await
            .expect("bad share at the quorum must not fail the client's reconstruction");
        client
            .process(
                2,
                msg_from(shares_vec[2].clone(), 2),
                client_network.clone(),
            )
            .await
            .expect("bad share at the quorum must not fail the client's reconstruction");

        // The 4th share gives OEC the degree+t+2 points it needs to correct the bad one, and the
        // masked-input broadcast should now go out without error.
        client
            .process(
                3,
                msg_from(shares_vec[3].clone(), 3),
                client_network.clone(),
            )
            .await
            .expect("the 4th share must let reconstruction and broadcast succeed");
    }

    /// `2t+1` nodes send random shares to the client, which reconstructs the random value and
    /// broadcasts the masked input. Some node, which is not one of the `2t+1` has not sent its
    /// random share and receives the masked input before even having called `InputServer::init`.
    #[tokio::test]
    async fn test_init_before_input_handler() {
        let n = 4;
        let t = 1;
        let clientid = 100;
        let rand_secret = Fr::from(1);
        let input = Fr::from(10);

        let config = FakeNetworkConfig::new(500);
        let (net, mut receivers, mut client_recv_map) =
            FakeInnerNetwork::new(n, Some(vec![clientid]), config);
        let client_inboxes = client_recv_map.remove(&clientid).unwrap();

        let inbox: Vec<(SenderId, tokio::sync::mpsc::Receiver<Vec<u8>>)> = client_inboxes
            .into_iter()
            .enumerate()
            .map(|(i, r)| (SenderId::Node(i), r))
            .collect();

        let mut client_recv = fan_in_inboxes(inbox);
        let network: Vec<_> = (0..n)
            .map(|id| Arc::new(FakeNetwork::new(id, net.clone())))
            .collect();
        let client_network: Arc<FakeNetwork> =
            Arc::new(FakeNetwork::new_client(clientid, net.clone()));

        let mut rng = test_rng();
        let rand_shares = RobustShare::compute_shares(rand_secret, n, t, None, &mut rng).unwrap();

        let mut client =
            InputClient::<Fr, Avid<SessionId>>::new(clientid, n, t, 111, vec![input].clone())
                .unwrap();
        let mut nodes: Vec<_> = (0..n)
            .map(|i| InputServer::<Fr, Avid<SessionId>>::new(i, n, t, 111, vec![clientid]).unwrap())
            .collect();

        // all but one node call init
        for i in 0..nodes.len() - 1 {
            assert!(nodes[i]
                .init(
                    clientid,
                    vec![rand_shares[i].clone()],
                    1,
                    network[i].clone()
                )
                .await
                .is_ok());

            // check that nodes that called init have random shares now
            let status = nodes[i].status_receiver.borrow();
            let client_status = status.get(&clientid);
            assert!(client_status.is_some() && client_status.unwrap().0 == InputType::RandomShares);
        }

        // check that node that did not call init has no data
        {
            let status = nodes[3].status_receiver.borrow();
            let client_status = status.get(&clientid);
            assert!(client_status.is_some() && client_status.unwrap().0 == InputType::Empty);
        }

        // receive random shares to send masked input
        for _ in 0..3 {
            let (sender, raw) = client_recv.recv().await.unwrap();
            let SenderId::Node(sender) = sender else {
                panic!("Unexpected sender kind");
            };
            let wrapped: WrappedMessage =
                wire_format::deserialize(&raw).expect("deserialization error");
            match wrapped {
                WrappedMessage::Input(msg) => {
                    assert!(client
                        .process(sender, msg, client_network.clone())
                        .await
                        .is_ok());
                }
                _ => panic!("Unexpected message"),
            }
        }

        // run RBC for masked input and eventually process it
        for (i, node) in nodes.iter_mut().enumerate() {
            let network = network.clone();
            let mut node = node.clone();
            let receiver = receivers.remove(0);
            let inbox: Vec<(SenderId, tokio::sync::mpsc::Receiver<Vec<u8>>)> = receiver
                .into_iter() // MOVE the receivers
                .enumerate()
                .map(|(i, r)| (SenderId::Node(i), r))
                .collect();
            let mut merged_rx = fan_in_inboxes(inbox);
            tokio::spawn(async move {
                while let Some(raw_msg) = merged_rx.recv().await {
                    let wrapped: WrappedMessage =
                        wire_format::deserialize(&raw_msg.1).expect("deserialization error");

                    let _ = match wrapped {
                        WrappedMessage::Rbc(rbc_msg) => {
                            let _ = node.rbc.process(rbc_msg, network[i].clone()).await;
                            let _ = node.drain_rbc_output().await;
                        }
                        _ => {
                            panic!();
                        }
                    };
                }
            });
        }

        // wait for client to reconstruct and broadcast masked input
        sleep(Duration::from_millis(200)).await;

        // check that node that did not call init has received masked input
        {
            let status = nodes[3].status_receiver.borrow();
            let client_status = status.get(&clientid);
            assert!(client_status.is_some() && client_status.unwrap().0 == InputType::MaskedInputs);
        }
        nodes[3]
            .init(
                clientid,
                vec![rand_shares[3].clone()],
                1,
                network[3].clone(),
            )
            .await
            .unwrap();
        // check that node that called init last now also has input share
        {
            let status = nodes[3].status_receiver.borrow();
            let client_status = status.get(&clientid);
            assert!(client_status.is_some() && client_status.unwrap().0 == InputType::InputShares);
        }

        let mut recovered_shares = vec![];
        for node in &mut nodes {
            let shares = node
                .wait_for_all_inputs(Duration::from_millis(1))
                .await
                .expect("input error");
            let client_shares = shares.get(&clientid).unwrap();
            recovered_shares.push(client_shares[0].clone());
        }

        let (_, r) = RobustShare::recover_secret(&recovered_shares, n, t).unwrap();
        assert_eq!(r, input);
    }
}
