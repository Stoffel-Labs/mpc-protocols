//! Benchmarks for the unary integer comparisons (`ltz_int`, `eqz_int`). Nodes
//! start with all raw pools at zero and declare the comparison workload, so
//! preprocessing is sized exactly for the measured ops. Two groups:
//! `comparison` times the online phase only; `comparison_preprocessing` times
//! the preprocessing run that workload induces.

#[path = "bench_utils.rs"]
mod bench_utils;
use ark_bls12_381::Fr;
use ark_std::rand::{
    rngs::{OsRng, StdRng},
    SeedableRng,
};
use bench_utils::{create_nodes, spawn_receivers, test_setup};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use std::{sync::Arc, time::Duration};
use stoffelcrypto::common::rbc::rbc::Avid;
use stoffelcrypto::common::types::integer::SecretInt;
use stoffelcrypto::common::{MPCTypeOps, PreprocessingMPCProtocol, SecretSharingScheme};
use stoffelcrypto::honeybadger::{
    robust_interpolate::robust_interpolate::RobustShare, HoneyBadgerMPCNode, SessionId,
};
use stoffelmpc_network::fake_network::FakeNetwork;

type Node = HoneyBadgerMPCNode<Fr, Avid<SessionId>>;
type Sint = SecretInt<Fr, RobustShare<Fr>>;

#[derive(Clone, Copy)]
enum CmpOp {
    Ltz,
    Eqz,
}

impl CmpOp {
    fn name(self) -> &'static str {
        match self {
            CmpOp::Ltz => "ltz_int",
            CmpOp::Eqz => "eqz_int",
        }
    }
}

/// Builds nodes with zero raw pools, declares the comparison workload, and
/// wires up the receive loops. Preprocessing has not run yet.
fn build_nodes(
    op: CmpOp,
    n_parties: usize,
    t: usize,
    k: usize,
    n_ops: usize,
) -> (Vec<Node>, Vec<Arc<FakeNetwork>>) {
    let (network, receivers) = test_setup(n_parties);
    let mut nodes = create_nodes(n_parties, t, 0, 0, 0, 0, 1);
    for node in nodes.iter_mut() {
        match op {
            CmpOp::Ltz => node.params.add_ltz_ops(k, n_ops),
            CmpOp::Eqz => node.params.add_eqz_ops(k, n_ops),
        }
    }
    spawn_receivers(receivers, nodes.clone(), network.clone());
    (nodes, network)
}

async fn run_preprocessing(nodes: &[Node], network: &[Arc<FakeNetwork>]) {
    let handles: Vec<_> = (0..nodes.len())
        .map(|pid| {
            let mut node = nodes[pid].clone();
            let net = network[pid].clone();
            let mut rng = StdRng::from_rng(OsRng).unwrap();
            tokio::spawn(async move {
                node.run_preprocessing(net, &mut rng)
                    .await
                    .expect("preprocessing failed");
            })
        })
        .collect();
    futures::future::join_all(handles).await;
}

async fn setup_comparison(
    op: CmpOp,
    n_parties: usize,
    t: usize,
    k: usize,
    n_ops: usize,
) -> (Vec<Node>, Vec<Arc<FakeNetwork>>, Vec<Vec<Sint>>) {
    let (nodes, network) = build_nodes(op, n_parties, t, k, n_ops);
    run_preprocessing(&nodes, &network).await;

    // Timing is value-independent, so any in-range operand works.
    let mut rng = StdRng::from_rng(OsRng).unwrap();
    let mut inputs = vec![Vec::new(); n_parties];
    for i in 0..n_ops {
        let value = Fr::from((i % 100 + 1) as u64);
        let shares = RobustShare::compute_shares(value, n_parties, t, None, &mut rng).unwrap();
        for pid in 0..n_parties {
            inputs[pid].push(SecretInt::new(shares[pid].clone(), k));
        }
    }

    (nodes, network, inputs)
}

async fn run_comparison(
    op: CmpOp,
    nodes: Vec<Node>,
    network: Vec<Arc<FakeNetwork>>,
    inputs: Vec<Vec<Sint>>,
) {
    let handles: Vec<_> = (0..nodes.len())
        .map(|pid| {
            let mut node = nodes[pid].clone();
            let net = network[pid].clone();
            let xs = inputs[pid].clone();
            tokio::spawn(async move {
                for x in xs {
                    match op {
                        CmpOp::Ltz => {
                            node.ltz_int(x, net.clone()).await.expect("ltz_int failed");
                        }
                        CmpOp::Eqz => {
                            node.eqz_int(x, net.clone()).await.expect("eqz_int failed");
                        }
                    }
                }
            })
        })
        .collect();
    futures::future::join_all(handles).await;
}

fn bench_comparison(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();

    // (n_parties, t, k, n_ops) — k = operand bit width
    let params: &[(usize, usize, usize, usize)] =
        &[(4, 1, 8, 1), (4, 1, 32, 1), (7, 2, 8, 1), (7, 2, 32, 1)];

    let mut group = c.benchmark_group("comparison");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(60));

    for &op in &[CmpOp::Ltz, CmpOp::Eqz] {
        for &(n, t, k, ops) in params {
            group.bench_with_input(
                BenchmarkId::new(op.name(), format!("n{n}_t{t}_k{k}_ops{ops}")),
                &(n, t, k, ops),
                |b, &(n, t, k, ops)| {
                    b.to_async(&rt).iter_custom(|iters| async move {
                        let mut total = Duration::ZERO;
                        for _ in 0..iters {
                            let (nodes, network, inputs) = setup_comparison(op, n, t, k, ops).await;
                            let start = std::time::Instant::now();
                            run_comparison(op, nodes, network, inputs).await;
                            total += start.elapsed();
                        }
                        total
                    })
                },
            );
        }
    }

    group.finish();
}

fn bench_comparison_preprocessing(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();

    // (n_parties, t, k, n_ops) — k = operand bit width
    let params: &[(usize, usize, usize, usize)] =
        &[(4, 1, 8, 1), (4, 1, 32, 1), (7, 2, 8, 1), (7, 2, 32, 1)];

    let mut group = c.benchmark_group("comparison_preprocessing");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(60));

    for &op in &[CmpOp::Ltz, CmpOp::Eqz] {
        for &(n, t, k, ops) in params {
            group.bench_with_input(
                BenchmarkId::new(op.name(), format!("n{n}_t{t}_k{k}_ops{ops}")),
                &(n, t, k, ops),
                |b, &(n, t, k, ops)| {
                    b.to_async(&rt).iter_custom(|iters| async move {
                        let mut total = Duration::ZERO;
                        for _ in 0..iters {
                            let (nodes, network) = build_nodes(op, n, t, k, ops);
                            let start = std::time::Instant::now();
                            run_preprocessing(&nodes, &network).await;
                            total += start.elapsed();
                        }
                        total
                    })
                },
            );
        }
    }

    group.finish();
}

criterion_group!(benches, bench_comparison, bench_comparison_preprocessing);
criterion_main!(benches);
