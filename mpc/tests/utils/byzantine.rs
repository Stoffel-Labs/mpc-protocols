//! Byzantine fault-injection harness for turmoil end-to-end tests.
//!
//! A Byzantine party in this model is a *party*, not a faulty network: it is an authenticated
//! peer that runs arbitrary code instead of the honest node loop. Turmoil hosts already run
//! arbitrary async code and speak the real wire protocol over authenticated streams, so an
//! attacker is simply a host that crafts raw [`WrappedMessage`] bytes and sends them through the
//! ordinary [`Network`]. The honest nodes' dispatch chokepoint therefore sees a genuine
//! authenticated sender — every attack here is inside the fault model, not a wire forgery.
//!
//! This module provides the message-forging primitives; individual attack scripts live in the
//! test files that use them.

use std::sync::Arc;
use std::time::Duration;

use stoffelcrypto::common::rbc::rbc_store::{GenericMsgType, Msg, MsgTypeAvid};
use stoffelcrypto::common::rbc::utils::gen_merkletree;
use stoffelcrypto::common::wire_format;
use stoffelcrypto::common::ProtocolSessionId;
use stoffelcrypto::honeybadger::{ProtocolType, SessionId, WrappedMessage};
use stoffelnet::network_utils::Network;

/// Builds a self-consistent AVID `ECHO` that passes `verify_merkle` for `attacker_id`'s leaf.
///
/// The attacker builds its own Merkle tree over `n` shards and proves membership of its own leaf —
/// exactly what the vulnerability report means by "a self-created Merkle tree". Verification
/// happens *before* the handler allocates/charges a session, so a forged ECHO must pass it to
/// consume any quota at all; one that failed would be dropped for free and exercise nothing.
///
/// `session_id` carries an attacker-chosen dealer field (`sub_id`); for ECHO/READY the dispatch
/// layer does not bind `sub_id` to the sender, which is the whole point of the attack.
pub fn forge_avid_echo(
    attacker_id: usize,
    n: usize,
    session_id: SessionId,
    shard_len: usize,
    salt: u8,
) -> Vec<u8> {
    // `n` distinct leaves so the tree is well-formed and roots vary across sessions.
    let shards: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut s = vec![salt ^ (i as u8); shard_len.max(1)];
            s[0] = (i as u8).wrapping_add(salt);
            s
        })
        .collect();

    let tree = gen_merkletree(&shards);
    let root = tree.root().expect("forged merkle tree must have a root");
    let proof = tree.proof(&[attacker_id]).to_bytes();

    let mut metadata = Vec::with_capacity(32 + proof.len());
    metadata.extend_from_slice(&root);
    metadata.extend_from_slice(&proof);

    let msg = Msg::new(
        attacker_id,
        session_id,
        0,
        shards[attacker_id].clone(),
        metadata,
        GenericMsgType::Avid(MsgTypeAvid::Echo),
    );
    wire_format::serialize(&WrappedMessage::Rbc(msg)).expect("serialize forged echo")
}

/// Builds a (self-Merkle-valid) AVID `SEND` for the client-input protocol at `exec_id = 0,
/// round_id = 0` — the shape the dispatch layer recognizes as a client input broadcast. Used to
/// check that a *consensus node* stamping this shape is rejected as not being in client-id space;
/// the Merkle validity isolates that id-space guard as the sole reason for rejection.
pub fn forge_input_send(sender_id: usize, n: usize, instance_id: u32, shard_len: usize) -> Vec<u8> {
    let session_id = SessionId::new(
        ProtocolType::Input,
        SessionId::pack_slot(0, sender_id as u8, 0),
        instance_id,
    );
    let shards: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut s = vec![i as u8; shard_len.max(1)];
            s[0] = i as u8;
            s
        })
        .collect();
    let tree = gen_merkletree(&shards);
    let root = tree.root().expect("forged merkle tree must have a root");
    let proof = tree.proof(&[sender_id]).to_bytes();
    let mut metadata = Vec::with_capacity(32 + proof.len());
    metadata.extend_from_slice(&root);
    metadata.extend_from_slice(&proof);
    let msg = Msg::new(
        sender_id,
        session_id,
        0,
        shards[sender_id].clone(),
        metadata,
        GenericMsgType::Avid(MsgTypeAvid::Send),
    );
    wire_format::serialize(&WrappedMessage::Rbc(msg)).expect("serialize forged input send")
}

/// Builds an AVID ECHO whose metadata is shorter than the 32-byte Merkle root — a structurally
/// valid wire message that is semantically malformed. The RBC handler must reject it (not panic on
/// the `metadata[0..32]` slice) and allocate nothing.
pub fn forge_malformed_echo(attacker_id: usize, session_id: SessionId) -> Vec<u8> {
    let msg = Msg::new(
        attacker_id,
        session_id,
        0,
        vec![0u8; 16],
        vec![0u8; 10], // < 32: no room for a Merkle root
        GenericMsgType::Avid(MsgTypeAvid::Echo),
    );
    wire_format::serialize(&WrappedMessage::Rbc(msg)).expect("serialize malformed echo")
}

/// A canonical RanSha RBC session id with an attacker-chosen dealer (`victim_dealer` in `sub_id`).
pub fn forged_ransha_session(exec_id: u64, victim_dealer: u8, instance_id: u32) -> SessionId {
    SessionId::new(
        ProtocolType::Ransha,
        SessionId::pack_slot(exec_id, victim_dealer, 0),
        instance_id,
    )
}

/// Floods `targets` with `count` distinct forged RanSha ECHOs, each naming `victim_dealer` as the
/// session's dealer field while being sent (authenticated) by `attacker_id`.
///
/// Pre-fix (dealer-field attribution), every forged shard is charged to `victim_dealer`'s per-peer
/// quota at each honest node, so a large enough flood starves that victim's legitimate RBC traffic.
/// Post-fix (sender attribution + byte ledger) the charge lands on `attacker_id`, leaving every
/// other party's budget untouched.
///
/// `pace` is a per-round delay. Under turmoil a sender that outruns the receiver overflows the
/// simulated TCP socket buffer (turmoil panics instead of back-pressuring as a real kernel would),
/// so the flood is paced to stay within it — a simulation constraint, not a weakening of the attack.
pub async fn flood_forged_echoes<N: Network + Send + Sync>(
    network: Arc<N>,
    attacker_id: usize,
    n: usize,
    victim_dealer: u8,
    instance_id: u32,
    targets: &[usize],
    count: usize,
    shard_len: usize,
    pace: Duration,
) {
    const EXEC_BASE: u64 = 1_000_000;
    for k in 0..count {
        let sid = forged_ransha_session(EXEC_BASE + k as u64, victim_dealer, instance_id);
        let bytes = forge_avid_echo(attacker_id, n, sid, shard_len, (k & 0xff) as u8);
        for &t in targets {
            let _ = network.send(t, &bytes).await;
        }
        tokio::time::sleep(pace).await;
    }
}
