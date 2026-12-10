//! Byzantine fault-injection tests over the turmoil network (security branch).
//!
//! These exercise honest nodes' liveness and resource accounting while an authenticated peer runs
//! an attack script, end to end through the real dispatch chokepoint and wire transport — the
//! coverage the all-honest turmoil suite and the isolated store unit tests cannot provide.

mod utils;

use crate::utils::{
    byzantine::{
        flood_forged_echoes, forge_avid_echo, forge_input_send, forge_malformed_echo,
        forged_ransha_session,
    },
    test_utils::{create_global_nodes, setup_quiet_tracing, unused_precision},
    turmoil::{
        add_driver, collect_results, collect_results_with_hold, turmoil_setup_high_capacity,
    },
};
use ark_bls12_381::Fr;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use chacha20poly1305::aead::OsRng;
use std::sync::Arc;
use stoffelcrypto::common::rbc::rbc::Avid;
use stoffelcrypto::common::{wire_format, MPCProtocol, ProtocolSessionId, SecretSharingScheme};
use stoffelcrypto::honeybadger::{
    output::output::{OutputClient, OutputServer},
    robust_interpolate::robust_interpolate::RobustShare,
    share_gen::{RanShaError, RanShaState},
    ProtocolType, SessionId, WrappedMessage, MIN_STATISTICAL_SECURITY,
};
use stoffelmpc_network::{fake_network::SenderId, turmoil_network::TurmoilNetwork};
use stoffelnet::network_utils::{Network, NetworkError};
use tokio::time::{sleep, timeout, Duration};

/// A Byzantine party floods honest nodes with self-Merkled AVID ECHOs whose dealer field names a
/// victim, while all four parties run a legitimate RanSha. The honest parties must still finish:
/// sender attribution keeps the flood charged to the attacker, and the byte ledger keeps it
/// bounded, so no honest party's RBC budget is starved. Before `6f1a2ad` the forged shards were
/// charged to the victim dealer, so a large enough flood could stall the victim's own dealing.
#[test]
fn ransha_survives_forged_dealer_echo_flood_turmoil() {
    setup_quiet_tracing();

    let n_parties = 4usize;
    let t = 1usize;
    let instance_id = 111u32;
    let attacker = 3usize;
    let victim_dealer = 0u8;

    // Flood parameters: moderate by default so CI stays fast while still driving many distinct
    // forged sessions through the full quota/byte-ledger path. Raising `flood_count` past the
    // per-peer RBC cap (MAX_RBC_SESSIONS / n) or `shard_len * flood_count` past the per-sender
    // byte budget is what makes the pre-fix (victim-attributed) code starve the victim.
    let flood_count = 400usize;
    let shard_len = 256usize;

    let session_id = SessionId::new(
        ProtocolType::Ransha,
        SessionId::pack_slot(123, 0, 0),
        instance_id,
    );

    // Enlarged TCP + inbound buffers so turmoil can absorb the finite forged-ECHO burst instead of
    // panicking "socket buffer full" (a simulation limit, not honest-node behavior).
    let (mut sim, inner) =
        turmoil_setup_high_capacity(n_parties, vec![], Some((10, 2000)), 4096, 4096);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, TurmoilNetwork>(
        n_parties,
        t,
        0,
        0,
        instance_id,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    let (tx, rx_done) = std::sync::mpsc::channel::<Result<(), String>>();

    for id in 0..n_parties {
        let inner = inner.clone();
        let node = nodes[id].clone();
        let tx = tx.clone();

        sim.host(format!("node{}", id), move || {
            let inner = inner.clone();
            let mut node = node.clone();
            let tx = tx.clone();

            async move {
                let (network, mut rx) = TurmoilNetwork::new(SenderId::Node(id), inner).await;
                sleep(Duration::from_millis(50)).await;
                let network = Arc::new(network);
                let mut rng = StdRng::from_rng(OsRng).unwrap();

                // Every party, attacker included, deals its legitimate RanSha contribution — RanSha
                // needs all n initial shares to progress, so the attacker stays otherwise-honest and
                // the flood is the only adversarial variable.
                match node
                    .preprocess
                    .share_gen
                    .init(session_id, &mut rng, network.clone())
                    .await
                {
                    Ok(()) | Err(RanShaError::NetworkError(NetworkError::SendError)) => {}
                    Err(e) => {
                        let _ = tx.send(Err(format!("node {} init error: {:?}", id, e)));
                        return Ok(());
                    }
                }

                // The attacker deals first (above), so its own legitimate session is already
                // admitted, then floods the honest nodes for the rest of the run.
                if id == attacker {
                    let flood_net = network.clone();
                    tokio::spawn(async move {
                        flood_forged_echoes(
                            flood_net,
                            attacker,
                            n_parties,
                            victim_dealer,
                            instance_id,
                            &[0, 1, 2],
                            flood_count,
                            shard_len,
                            Duration::from_millis(5),
                        )
                        .await;
                    });
                }

                let result = timeout(Duration::from_secs(30), async {
                    loop {
                        match rx.recv().await {
                            Some((sender, msg)) => {
                                let sender_id = match sender {
                                    SenderId::Node(i) => i,
                                    SenderId::Client(i) => i,
                                };
                                node.process(sender_id, msg, network.clone()).await.unwrap();
                            }
                            None => break,
                        }

                        let store = node
                            .preprocess
                            .share_gen
                            .get_or_create_store(session_id, node.id)
                            .await
                            .unwrap();
                        if store.lock().await.state == RanShaState::Finished {
                            break;
                        }
                    }
                })
                .await;

                if result.is_err() {
                    let _ = tx.send(Err(format!("node {} timed out under flood", id)));
                    return Ok(());
                }

                // Honest output integrity must survive the flood too.
                let store = node
                    .preprocess
                    .share_gen
                    .get_or_create_store(session_id, node.id)
                    .await
                    .unwrap();
                let store = store.lock().await;
                if store.computed_r_shares.len() != n_parties {
                    let _ = tx.send(Err(format!(
                        "node {} expected {} shares, got {}",
                        id,
                        n_parties,
                        store.computed_r_shares.len()
                    )));
                    return Ok(());
                }
                for s_t in store.computed_r_shares.iter() {
                    if s_t.degree != t || s_t.id != node.id {
                        let _ = tx.send(Err(format!("node {} corrupted share under flood", id)));
                        return Ok(());
                    }
                }

                let _ = tx.send(Ok(()));
                Ok(())
            }
        });
    }

    drop(tx);
    add_driver(&mut sim, 90);
    collect_results(sim, rx_done, n_parties);
}

/// Directly proves sender attribution end-to-end: an authenticated attacker floods one honest node
/// with self-Merkled forged ECHOs whose dealer field (`sub_id`) names a victim party. After the
/// honest node processes exactly the flood, its AVID byte ledger must charge the bytes to the
/// *attacker*, with the *victim* charged nothing. Before `6f1a2ad` the charge went to the forgeable
/// dealer field, i.e. the victim — the quota-misattribution the fix closes.
#[test]
fn forged_dealer_echo_charges_attacker_not_victim_turmoil() {
    setup_quiet_tracing();

    let n_parties = 4usize;
    let t = 1usize;
    let instance_id = 222u32;
    let attacker = 3usize;
    let observer = 0usize; // honest node we inspect
    let victim_dealer = 1u8; // dealer field the attacker forges onto its ECHOs
    let flood_count = 50usize;
    let shard_len = 256usize;

    let (mut sim, inner) =
        turmoil_setup_high_capacity(n_parties, vec![], Some((10, 200)), 4096, 4096);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, TurmoilNetwork>(
        n_parties,
        t,
        0,
        0,
        instance_id,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    let (tx, rx_done) = std::sync::mpsc::channel::<Result<(), String>>();

    for id in 0..n_parties {
        let inner = inner.clone();
        let node = nodes[id].clone();
        let tx = tx.clone();

        sim.host(format!("node{}", id), move || {
            let inner = inner.clone();
            let mut node = node.clone();
            let tx = tx.clone();

            async move {
                let (network, mut rx) = TurmoilNetwork::new(SenderId::Node(id), inner).await;
                let network = Arc::new(network);

                if id == attacker {
                    // Let the observer's loop be ready, then flood exactly `flood_count` forged ECHOs.
                    sleep(Duration::from_millis(100)).await;
                    flood_forged_echoes(
                        network.clone(),
                        attacker,
                        n_parties,
                        victim_dealer,
                        instance_id,
                        &[observer],
                        flood_count,
                        shard_len,
                        Duration::from_millis(2),
                    )
                    .await;
                    let _ = tx.send(Ok(()));
                    return Ok(());
                }

                if id != observer {
                    // Other honest parties exist only so the network mesh forms; they send nothing.
                    let _ = tx.send(Ok(()));
                    return Ok(());
                }

                // Observer: process exactly the flood, then inspect attribution.
                let processed = timeout(Duration::from_secs(30), async {
                    for _ in 0..flood_count {
                        match rx.recv().await {
                            Some((sender, msg)) => {
                                let sender_id = match sender {
                                    SenderId::Node(i) => i,
                                    SenderId::Client(i) => i,
                                };
                                node.process(sender_id, msg, network.clone()).await.unwrap();
                            }
                            None => break,
                        }
                    }
                })
                .await;

                if processed.is_err() {
                    let _ = tx.send(Err(format!(
                        "observer {} timed out before receiving the full flood",
                        observer
                    )));
                    return Ok(());
                }

                let ledger = node.preprocess.share_gen.rbc.byte_ledger.lock().unwrap();
                let attacker_bytes = ledger.sender_bytes(attacker);
                let victim_bytes = ledger.sender_bytes(victim_dealer as usize);
                let expected = flood_count * shard_len;

                if victim_bytes != 0 {
                    let _ = tx.send(Err(format!(
                        "victim dealer {} was charged {} bytes — quota misattributed to the forgeable dealer field",
                        victim_dealer, victim_bytes
                    )));
                    return Ok(());
                }
                if attacker_bytes < expected {
                    let _ = tx.send(Err(format!(
                        "attacker charged {} bytes, expected >= {} (flood not attributed to sender)",
                        attacker_bytes, expected
                    )));
                    return Ok(());
                }

                let _ = tx.send(Ok(()));
                Ok(())
            }
        });
    }

    drop(tx);
    add_driver(&mut sim, 60);
    collect_results(sim, rx_done, n_parties);
}

/// The dispatch chokepoint authenticates the claimed `sender_id` against the transport identity.
/// A Byzantine party that stamps someone else's id onto a (otherwise valid, self-Merkled) ECHO
/// must be rejected before any RBC state is allocated — otherwise the whole sender-attributed quota
/// scheme is forgeable. The honest node both rejects the message and charges no bytes to anyone.
#[test]
fn spoofed_sender_id_is_rejected_at_dispatch_turmoil() {
    setup_quiet_tracing();

    let n_parties = 4usize;
    let t = 1usize;
    let instance_id = 333u32;
    let attacker = 3usize; // real transport identity
    let impersonated = 0usize; // id stamped into the forged message
    let observer = 1usize; // honest node that receives and rejects it

    let (mut sim, inner) =
        turmoil_setup_high_capacity(n_parties, vec![], Some((10, 200)), 4096, 4096);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, TurmoilNetwork>(
        n_parties,
        t,
        0,
        0,
        instance_id,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    let (tx, rx_done) = std::sync::mpsc::channel::<Result<(), String>>();

    for id in 0..n_parties {
        let inner = inner.clone();
        let node = nodes[id].clone();
        let tx = tx.clone();

        sim.host(format!("node{}", id), move || {
            let inner = inner.clone();
            let mut node = node.clone();
            let tx = tx.clone();

            async move {
                let (network, mut rx) = TurmoilNetwork::new(SenderId::Node(id), inner).await;
                let network = Arc::new(network);

                if id == attacker {
                    sleep(Duration::from_millis(100)).await;
                    // A fully valid ECHO for `impersonated`'s leaf, but sent over the attacker's own
                    // authenticated stream — so the only thing wrong is the stamped sender id.
                    let spoofed = forge_avid_echo(
                        impersonated,
                        n_parties,
                        forged_ransha_session(42, impersonated as u8, instance_id),
                        256,
                        7,
                    );
                    let _ = network.send(observer, &spoofed).await;
                    let _ = tx.send(Ok(()));
                    return Ok(());
                }

                if id != observer {
                    let _ = tx.send(Ok(()));
                    return Ok(());
                }

                // Observer: the one message it receives must be rejected by `process`.
                let got = timeout(Duration::from_secs(30), rx.recv()).await;
                let (sender, msg) = match got {
                    Ok(Some(pair)) => pair,
                    _ => {
                        let _ = tx.send(Err("observer never received the spoofed message".into()));
                        return Ok(());
                    }
                };
                let transport_sender = match sender {
                    SenderId::Node(i) => i,
                    SenderId::Client(i) => i,
                };
                // Transport identity is the attacker's, not the impersonated id.
                if transport_sender != attacker {
                    let _ = tx.send(Err(format!(
                        "expected transport sender {}, got {}",
                        attacker, transport_sender
                    )));
                    return Ok(());
                }

                match node.process(transport_sender, msg, network.clone()).await {
                    Ok(()) => {
                        let _ = tx.send(Err(
                            "spoofed-sender message was accepted — dispatch auth bypassed".into(),
                        ));
                        return Ok(());
                    }
                    Err(_) => { /* rejected, as required */ }
                }

                // No state may have been allocated for the rejected message.
                let ledger = node.preprocess.share_gen.rbc.byte_ledger.lock().unwrap();
                if ledger.sender_bytes(attacker) != 0 || ledger.sender_bytes(impersonated) != 0 {
                    let _ = tx.send(Err(
                        "rejected spoofed message still charged bytes to the ledger".into(),
                    ));
                    return Ok(());
                }

                let _ = tx.send(Ok(()));
                Ok(())
            }
        });
    }

    drop(tx);
    add_driver(&mut sim, 60);
    collect_results(sim, rx_done, n_parties);
}

/// Asynchrony tolerance under adversarial scheduling: one honest node's links are *held* (every
/// message to and from it buffered, not dropped) for an initial window while the other three run
/// RanSha, then released. Because HoneyBadger assumes an asynchronous network where an adversary
/// may arbitrarily delay messages, all honest parties — the delayed one included — must still
/// converge on correct shares once the backlog is delivered. This exercises delivery orderings the
/// all-honest latency suite never forces.
#[test]
fn ransha_converges_after_held_node_links_released_turmoil() {
    setup_quiet_tracing();

    let n_parties = 4usize;
    let t = 1usize;
    let instance_id = 444u32;
    let held = 2usize; // the node whose links are withheld then released

    let session_id = SessionId::new(
        ProtocolType::Ransha,
        SessionId::pack_slot(77, 0, 0),
        instance_id,
    );

    let (mut sim, inner) =
        turmoil_setup_high_capacity(n_parties, vec![], Some((10, 500)), 4096, 4096);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, TurmoilNetwork>(
        n_parties,
        t,
        0,
        0,
        instance_id,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(60),
        vec![],
    );

    let (tx, rx_done) = std::sync::mpsc::channel::<Result<(), String>>();

    for id in 0..n_parties {
        let inner = inner.clone();
        let node = nodes[id].clone();
        let tx = tx.clone();

        sim.host(format!("node{}", id), move || {
            let inner = inner.clone();
            let mut node = node.clone();
            let tx = tx.clone();

            async move {
                let (network, mut rx) = TurmoilNetwork::new(SenderId::Node(id), inner).await;
                sleep(Duration::from_millis(50)).await;
                let network = Arc::new(network);
                let mut rng = StdRng::from_rng(OsRng).unwrap();

                match node
                    .preprocess
                    .share_gen
                    .init(session_id, &mut rng, network.clone())
                    .await
                {
                    Ok(()) | Err(RanShaError::NetworkError(NetworkError::SendError)) => {}
                    Err(e) => {
                        let _ = tx.send(Err(format!("node {} init error: {:?}", id, e)));
                        return Ok(());
                    }
                }

                let result = timeout(Duration::from_secs(60), async {
                    loop {
                        match rx.recv().await {
                            Some((sender, msg)) => {
                                let sender_id = match sender {
                                    SenderId::Node(i) => i,
                                    SenderId::Client(i) => i,
                                };
                                node.process(sender_id, msg, network.clone()).await.unwrap();
                            }
                            None => break,
                        }
                        let store = node
                            .preprocess
                            .share_gen
                            .get_or_create_store(session_id, node.id)
                            .await
                            .unwrap();
                        if store.lock().await.state == RanShaState::Finished {
                            break;
                        }
                    }
                })
                .await;

                if result.is_err() {
                    let _ = tx.send(Err(format!(
                        "node {} never converged after links were released",
                        id
                    )));
                    return Ok(());
                }

                let store = node
                    .preprocess
                    .share_gen
                    .get_or_create_store(session_id, node.id)
                    .await
                    .unwrap();
                let store = store.lock().await;
                if store.computed_r_shares.len() != n_parties {
                    let _ = tx.send(Err(format!(
                        "node {} expected {} shares, got {}",
                        id,
                        n_parties,
                        store.computed_r_shares.len()
                    )));
                    return Ok(());
                }

                let _ = tx.send(Ok(()));
                Ok(())
            }
        });
    }

    drop(tx);
    add_driver(&mut sim, 120);

    // Withhold every link touching the chosen node for the first second of simulated time.
    let held_links: Vec<(String, String)> = (0..n_parties)
        .filter(|&p| p != held)
        .map(|p| (format!("node{}", held), format!("node{}", p)))
        .collect();
    collect_results_with_hold(sim, rx_done, n_parties, &held_links, Duration::from_secs(1));
}

/// Panic-safety at the RBC boundary: a Byzantine peer sends a structurally valid wire message whose
/// RBC metadata is too short to hold a Merkle root. The honest node must reject it gracefully — a
/// panic on the `metadata[0..32]` slice would be a one-message node-kill DoS — and allocate no state.
#[test]
fn malformed_rbc_metadata_is_rejected_without_panic_turmoil() {
    setup_quiet_tracing();

    let n_parties = 4usize;
    let t = 1usize;
    let instance_id = 555u32;
    let attacker = 3usize;
    let observer = 0usize;

    let (mut sim, inner) =
        turmoil_setup_high_capacity(n_parties, vec![], Some((10, 200)), 4096, 4096);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, TurmoilNetwork>(
        n_parties,
        t,
        0,
        0,
        instance_id,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    let (tx, rx_done) = std::sync::mpsc::channel::<Result<(), String>>();

    for id in 0..n_parties {
        let inner = inner.clone();
        let node = nodes[id].clone();
        let tx = tx.clone();

        sim.host(format!("node{}", id), move || {
            let inner = inner.clone();
            let mut node = node.clone();
            let tx = tx.clone();

            async move {
                let (network, mut rx) = TurmoilNetwork::new(SenderId::Node(id), inner).await;
                let network = Arc::new(network);

                if id == attacker {
                    sleep(Duration::from_millis(100)).await;
                    let bad = forge_malformed_echo(
                        attacker,
                        forged_ransha_session(9, attacker as u8, instance_id),
                    );
                    let _ = network.send(observer, &bad).await;
                    let _ = tx.send(Ok(()));
                    return Ok(());
                }

                if id != observer {
                    let _ = tx.send(Ok(()));
                    return Ok(());
                }

                let got = timeout(Duration::from_secs(30), rx.recv()).await;
                let (sender, msg) = match got {
                    Ok(Some(pair)) => pair,
                    _ => {
                        let _ =
                            tx.send(Err("observer never received the malformed message".into()));
                        return Ok(());
                    }
                };
                let sender_id = match sender {
                    SenderId::Node(i) => i,
                    SenderId::Client(i) => i,
                };

                // Must return an error, not panic/unwind the host (turmoil would surface a panic as a
                // failed host); `process` returning Err is the graceful rejection we require.
                match node.process(sender_id, msg, network.clone()).await {
                    Ok(()) => {
                        let _ = tx.send(Err("malformed metadata was accepted".into()));
                        return Ok(());
                    }
                    Err(_) => { /* rejected gracefully */ }
                }

                let ledger = node.preprocess.share_gen.rbc.byte_ledger.lock().unwrap();
                if ledger.sender_bytes(attacker) != 0 {
                    let _ = tx.send(Err("malformed message charged bytes to the ledger".into()));
                    return Ok(());
                }

                let _ = tx.send(Ok(()));
                Ok(())
            }
        });
    }

    drop(tx);
    add_driver(&mut sim, 60);
    collect_results(sim, rx_done, n_parties);
}

/// Client-input dispatch guard: a consensus node that stamps the client-input-broadcast shape
/// (AVID SEND on the Input protocol at exec 0 / round 0) must be rejected — only parties in
/// client-id space may open an input session. The forged message is otherwise valid, so the id-space
/// guard is the sole reason it is turned away, and no RBC state is allocated for it.
#[test]
fn consensus_node_cannot_pose_as_input_client_turmoil() {
    setup_quiet_tracing();

    let n_parties = 4usize;
    let t = 1usize;
    let instance_id = 666u32;
    let attacker = 3usize; // a consensus node id (< n_parties)
    let observer = 0usize;

    let (mut sim, inner) =
        turmoil_setup_high_capacity(n_parties, vec![], Some((10, 200)), 4096, 4096);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, TurmoilNetwork>(
        n_parties,
        t,
        0,
        0,
        instance_id,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    let (tx, rx_done) = std::sync::mpsc::channel::<Result<(), String>>();

    for id in 0..n_parties {
        let inner = inner.clone();
        let node = nodes[id].clone();
        let tx = tx.clone();

        sim.host(format!("node{}", id), move || {
            let inner = inner.clone();
            let mut node = node.clone();
            let tx = tx.clone();

            async move {
                let (network, mut rx) = TurmoilNetwork::new(SenderId::Node(id), inner).await;
                let network = Arc::new(network);

                if id == attacker {
                    sleep(Duration::from_millis(100)).await;
                    let forged = forge_input_send(attacker, n_parties, instance_id, 256);
                    let _ = network.send(observer, &forged).await;
                    let _ = tx.send(Ok(()));
                    return Ok(());
                }

                if id != observer {
                    let _ = tx.send(Ok(()));
                    return Ok(());
                }

                let got = timeout(Duration::from_secs(30), rx.recv()).await;
                let (sender, msg) = match got {
                    Ok(Some(pair)) => pair,
                    _ => {
                        let _ =
                            tx.send(Err("observer never received the forged input send".into()));
                        return Ok(());
                    }
                };
                let sender_id = match sender {
                    SenderId::Node(i) => i,
                    SenderId::Client(i) => i,
                };

                match node.process(sender_id, msg, network.clone()).await {
                    Ok(()) => {
                        let _ = tx.send(Err(
                            "consensus node's forged input broadcast was accepted".into(),
                        ));
                        return Ok(());
                    }
                    Err(_) => { /* rejected: not in client-id space */ }
                }

                let ledger = node.preprocess.input.rbc.byte_ledger.lock().unwrap();
                if ledger.sender_bytes(attacker) != 0 {
                    let _ = tx.send(Err(
                        "rejected input broadcast still charged the ledger".into()
                    ));
                    return Ok(());
                }

                let _ = tx.send(Ok(()));
                Ok(())
            }
        });
    }

    drop(tx);
    add_driver(&mut sim, 60);
    collect_results(sim, rx_done, n_parties);
}

/// Forged shares in an online reconstruction: `t` Byzantine output servers send shares with their
/// correct id and degree but a wrong value, over the real transport, to an honest client. Robust
/// interpolation (OEC) must still recover the true secret once enough shares arrive. The in-memory
/// handler is unit-tested; this drives the full server->client path end to end with real Byzantine
/// senders.
#[test]
fn output_recovers_correct_secret_despite_t_forged_shares_turmoil() {
    setup_quiet_tracing();

    let n = 5usize;
    let t = 1usize;
    let instance_id = 777u32;
    let byzantine = 1usize; // one server (<= t) sends a wrong value
    let client_id = 0usize;

    // Shares of a known secret, computed once and handed to each server host.
    let secret = Fr::from(123_456u64);
    let mut rng = StdRng::seed_from_u64(7);
    let shares = RobustShare::<Fr>::compute_shares(secret, n, t, None, &mut rng).unwrap();

    let (mut sim, inner) =
        turmoil_setup_high_capacity(n, vec![client_id], Some((10, 300)), 4096, 4096);

    let (tx, rx_done) = std::sync::mpsc::channel::<Result<(), String>>();

    // Client host: collects shares and reconstructs.
    {
        let inner = inner.clone();
        let tx = tx.clone();
        sim.host("client0", move || {
            let inner = inner.clone();
            let tx = tx.clone();
            async move {
                let (network, mut rx) =
                    TurmoilNetwork::new(SenderId::Client(client_id), inner).await;
                let _ = &network;
                let mut client = OutputClient::<Fr>::new(client_id, n, t, instance_id, 1).unwrap();

                let result = timeout(Duration::from_secs(30), async {
                    loop {
                        match rx.recv().await {
                            Some((sender, bytes)) => {
                                let server_id = match sender {
                                    SenderId::Node(i) => i,
                                    SenderId::Client(i) => i,
                                };
                                if let Ok(WrappedMessage::Output(msg)) =
                                    wire_format::deserialize::<WrappedMessage>(&bytes)
                                {
                                    // Well-formed-but-wrong shares return Ok (handler retries); only
                                    // malformed ones would Err, which we surface.
                                    client.process(server_id, msg).await.unwrap();
                                }
                            }
                            None => break,
                        }
                        if client.get_output().is_some() {
                            break;
                        }
                    }
                })
                .await;

                if result.is_err() {
                    let _ = tx.send(Err("client never reconstructed the output".into()));
                    return Ok(());
                }
                match client.get_output() {
                    Some(out) if out == vec![secret] => {
                        let _ = tx.send(Ok(()));
                    }
                    other => {
                        let _ = tx.send(Err(format!(
                            "client reconstructed wrong value: {:?} (expected {:?})",
                            other,
                            vec![secret]
                        )));
                    }
                }
                Ok(())
            }
        });
    }

    // Server hosts: honest ones send their true share; the Byzantine one sends a wrong value.
    for id in 0..n {
        let inner = inner.clone();
        let tx = tx.clone();
        let my_share = {
            let mut s = shares[id].clone();
            if id == byzantine {
                s.share[0] += Fr::from(1u64);
            }
            s
        };
        sim.host(format!("node{}", id), move || {
            let inner = inner.clone();
            let tx = tx.clone();
            let my_share = my_share.clone();
            async move {
                let (network, _rx) = TurmoilNetwork::new(SenderId::Node(id), inner).await;
                let network = Arc::new(network);
                sleep(Duration::from_millis(50)).await;

                let server = OutputServer::new(id, n, instance_id).unwrap();
                match server
                    .init(client_id, vec![my_share], 1, network.clone())
                    .await
                {
                    Ok(()) => {}
                    Err(e) => {
                        let _ = tx.send(Err(format!("server {} init error: {:?}", id, e)));
                        return Ok(());
                    }
                }
                let _ = tx.send(Ok(()));
                Ok(())
            }
        });
    }

    drop(tx);
    add_driver(&mut sim, 60);
    collect_results(sim, rx_done, n + 1);
}

/// Threshold-boundary liveness: at n = 3t + 1 with the maximum t Byzantine parties the model
/// tolerates (here n=7, t=2 — two colluding attackers), honest RanSha must still complete. The two
/// attackers deal their legitimate contributions (RanSha needs all n) and additionally flood forged
/// dealer ECHOs at every honest node. Sender attribution + the byte ledger keep both floods charged
/// to their own senders, so the five honest parties are never starved.
#[test]
fn ransha_survives_t_colluding_byzantine_flood_turmoil() {
    setup_quiet_tracing();

    let n_parties = 7usize;
    let t = 2usize;
    let instance_id = 888u32;
    let attackers = [5usize, 6usize]; // exactly t colluding parties
    let honest = [0usize, 1, 2, 3, 4];
    let victim_dealer = 0u8;
    let flood_count = 200usize;
    let shard_len = 256usize;

    let session_id = SessionId::new(
        ProtocolType::Ransha,
        SessionId::pack_slot(321, 0, 0),
        instance_id,
    );

    let (mut sim, inner) =
        turmoil_setup_high_capacity(n_parties, vec![], Some((10, 1000)), 8192, 8192);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, TurmoilNetwork>(
        n_parties,
        t,
        0,
        0,
        instance_id,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(45),
        vec![],
    );

    let (tx, rx_done) = std::sync::mpsc::channel::<Result<(), String>>();

    for id in 0..n_parties {
        let inner = inner.clone();
        let node = nodes[id].clone();
        let tx = tx.clone();

        sim.host(format!("node{}", id), move || {
            let inner = inner.clone();
            let mut node = node.clone();
            let tx = tx.clone();

            async move {
                let (network, mut rx) = TurmoilNetwork::new(SenderId::Node(id), inner).await;
                sleep(Duration::from_millis(50)).await;
                let network = Arc::new(network);
                let mut rng = StdRng::from_rng(OsRng).unwrap();

                match node
                    .preprocess
                    .share_gen
                    .init(session_id, &mut rng, network.clone())
                    .await
                {
                    Ok(()) | Err(RanShaError::NetworkError(NetworkError::SendError)) => {}
                    Err(e) => {
                        let _ = tx.send(Err(format!("node {} init error: {:?}", id, e)));
                        return Ok(());
                    }
                }

                if attackers.contains(&id) {
                    let flood_net = network.clone();
                    tokio::spawn(async move {
                        flood_forged_echoes(
                            flood_net,
                            id,
                            n_parties,
                            victim_dealer,
                            instance_id,
                            &honest,
                            flood_count,
                            shard_len,
                            Duration::from_millis(5),
                        )
                        .await;
                    });
                }

                let result = timeout(Duration::from_secs(45), async {
                    loop {
                        match rx.recv().await {
                            Some((sender, msg)) => {
                                let sender_id = match sender {
                                    SenderId::Node(i) => i,
                                    SenderId::Client(i) => i,
                                };
                                node.process(sender_id, msg, network.clone()).await.unwrap();
                            }
                            None => break,
                        }
                        let store = node
                            .preprocess
                            .share_gen
                            .get_or_create_store(session_id, node.id)
                            .await
                            .unwrap();
                        if store.lock().await.state == RanShaState::Finished {
                            break;
                        }
                    }
                })
                .await;

                if result.is_err() {
                    let _ = tx.send(Err(format!(
                        "node {} timed out under t-colluding flood",
                        id
                    )));
                    return Ok(());
                }

                let store = node
                    .preprocess
                    .share_gen
                    .get_or_create_store(session_id, node.id)
                    .await
                    .unwrap();
                let store = store.lock().await;
                if store.computed_r_shares.len() != n_parties {
                    let _ = tx.send(Err(format!(
                        "node {} expected {} shares, got {}",
                        id,
                        n_parties,
                        store.computed_r_shares.len()
                    )));
                    return Ok(());
                }

                let _ = tx.send(Ok(()));
                Ok(())
            }
        });
    }

    drop(tx);
    add_driver(&mut sim, 120);
    collect_results(sim, rx_done, n_parties);
}
