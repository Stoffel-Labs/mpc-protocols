use std::time::Duration;

use stoffelmpc_network::{fake_network::FakeNetworkConfig, turmoil_network::TurmoilInnerNetwork};
use stoffelnet::network_utils::ClientId;
use turmoil::{Builder, Sim};

pub fn add_driver(sim: &mut Sim, secs: u64) {
    sim.client("driver", async move {
        tokio::time::sleep(Duration::from_secs(secs)).await;
        Ok::<(), Box<dyn std::error::Error>>(())
    });
}

pub fn collect_results(
    mut sim: Sim,
    rx_done: std::sync::mpsc::Receiver<Result<(), String>>,
    expected: usize,
) {
    sim.run().unwrap();
    let results: Vec<_> = std::iter::from_fn(|| rx_done.try_recv().ok()).collect();
    assert_eq!(
        results.len(),
        expected,
        "not all nodes reported: got {}/{}",
        results.len(),
        expected
    );
    for r in results {
        assert!(r.is_ok(), "node failed: {}", r.unwrap_err());
    }
}

pub fn turmoil_setup(
    n_nodes: usize,
    client_ids: Vec<ClientId>,
    latency: Option<(u64, u64)>,
) -> (turmoil::Sim<'static>, TurmoilInnerNetwork) {
    turmoil_setup_with_duration(n_nodes, client_ids, latency, Duration::from_mins(20))
}

/// Runs the sim while adversarially *holding* (buffering, not dropping) every message on the given
/// host-pair links until `hold_until` of simulated time has elapsed, then releasing them.
///
/// This models an asynchronous adversary that arbitrarily delays a party's messages — the scheduling
/// freedom HoneyBadger assumes the network has. Holding (vs partition) means nothing is lost, so the
/// protocol must still converge once the backlog is delivered. Messages on all other links flow
/// normally during the hold.
pub fn collect_results_with_hold(
    mut sim: Sim,
    rx_done: std::sync::mpsc::Receiver<Result<(), String>>,
    expected: usize,
    held_links: &[(String, String)],
    hold_until: Duration,
) {
    for (a, b) in held_links {
        sim.hold(a.as_str(), b.as_str());
    }

    // Step event-by-event so the release lands at a small elapsed time: the dense early protocol
    // traffic is processed first, so `elapsed` crosses `hold_until` long before the only late event
    // (each node's own receive timeout) could fire.
    loop {
        if sim.elapsed() >= hold_until {
            break;
        }
        match sim.step() {
            Ok(true) => {}
            Ok(false) => break, // every host finished already
            Err(e) => panic!("sim error during hold window: {e}"),
        }
    }

    for (a, b) in held_links {
        sim.release(a.as_str(), b.as_str());
    }

    sim.run().unwrap();

    let results: Vec<_> = std::iter::from_fn(|| rx_done.try_recv().ok()).collect();
    assert_eq!(
        results.len(),
        expected,
        "not all nodes reported: got {}/{}",
        results.len(),
        expected
    );
    for r in results {
        assert!(r.is_ok(), "node failed: {}", r.unwrap_err());
    }
}

pub fn turmoil_setup_with_duration(
    n_nodes: usize,
    client_ids: Vec<ClientId>,
    latency: Option<(u64, u64)>,
    simulation_duration: Duration,
) -> (turmoil::Sim<'static>, TurmoilInnerNetwork) {
    let sim = if let Some((min, max)) = latency {
        Builder::new()
            .min_message_latency(Duration::from_millis(min))
            .max_message_latency(Duration::from_millis(max))
            .simulation_duration(simulation_duration)
            .build()
    } else {
        Builder::new()
            .simulation_duration(simulation_duration)
            .build()
    };

    let inner = TurmoilInnerNetwork::new(
        n_nodes,
        if client_ids.is_empty() {
            None
        } else {
            Some(client_ids)
        },
        FakeNetworkConfig::new(100),
        7000,
        8000,
    );

    (sim, inner)
}

/// Like [`turmoil_setup`] but with an enlarged simulated TCP receive buffer (`tcp_capacity`) and
/// mpsc inbound channel. Byzantine flood tests send a burst an honest node drains only as fast as
/// it can Merkle-verify each message; turmoil panics ("socket buffer full") rather than
/// back-pressuring like a real kernel, so the buffer must be able to absorb the finite burst. This
/// is a simulation accommodation, not a change to what the honest node does.
pub fn turmoil_setup_high_capacity(
    n_nodes: usize,
    client_ids: Vec<ClientId>,
    latency: Option<(u64, u64)>,
    tcp_capacity: usize,
    channel_buff_size: usize,
) -> (turmoil::Sim<'static>, TurmoilInnerNetwork) {
    let sim = if let Some((min, max)) = latency {
        Builder::new()
            .min_message_latency(Duration::from_millis(min))
            .max_message_latency(Duration::from_millis(max))
            .simulation_duration(Duration::from_mins(20))
            .tcp_capacity(tcp_capacity)
            .build()
    } else {
        Builder::new()
            .simulation_duration(Duration::from_mins(20))
            .tcp_capacity(tcp_capacity)
            .build()
    };

    let mut config = FakeNetworkConfig::new(100);
    config.channel_buff_size = channel_buff_size;

    let inner = TurmoilInnerNetwork::new(
        n_nodes,
        if client_ids.is_empty() {
            None
        } else {
            Some(client_ids)
        },
        config,
        7000,
        8000,
    );

    (sim, inner)
}
