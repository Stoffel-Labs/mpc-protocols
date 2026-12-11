use crate::utils::comparison_utils::{field_to_signed_real, share_signed_fixed};
use crate::utils::test_utils::{
    construct_e2e_input, construct_e2e_input_mul, create_clients, create_global_nodes,
    fan_in_inboxes, generate_independent_shares, initialize_global_nodes_randousha,
    initialize_global_nodes_ransha, receive, receive_client, setup_tracing, test_setup,
    unused_precision,
};
use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, UniformRand};
use ark_std::{
    rand::{
        rngs::{OsRng, StdRng},
        SeedableRng,
    },
    test_rng,
};
use futures::future::join_all;
use std::collections::HashMap;
use stoffelcrypto::common::wire_format;
use stoffelcrypto::{
    common::{
        rbc::rbc::Avid,
        types::{
            fixed::{ClearFixedPoint, FixedPointPrecision, SecretFixedPoint},
            integer::SecretInt,
        },
        MPCProtocol, MPCTypeOps, PreprocessingMPCProtocol, ProtocolSessionId, SecretSharingScheme,
        ShamirShare,
    },
    honeybadger::{
        input::input::InputClient,
        ran_dou_sha::RanDouShaState,
        robust_interpolate::robust_interpolate::{Robust, RobustShare},
        share_gen::RanShaState,
        ProtocolType, SessionId, WrappedMessage, MIN_STATISTICAL_SECURITY,
    },
};
use stoffelmpc_network::fake_network::{FakeNetwork, SenderId};
use stoffelnet::network_utils::ClientId;
use tokio::{
    sync::mpsc,
    time::{sleep, timeout, Duration},
};
use tracing::info;

pub mod utils;

#[tokio::test]
async fn randousha_e2e() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;
    let session_id = SessionId::new(
        ProtocolType::Randousha,
        SessionId::pack_slot(123, 0, 0),
        111,
    );
    let degree_t = 1;

    //Setup
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);
    let (_, n_shares_t, n_shares_2t) = construct_e2e_input(n_parties, degree_t);
    // create global nodes
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        111,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    // spawn tasks to process received messages
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    // init all randousha nodes
    initialize_global_nodes_randousha(
        nodes.clone(),
        &n_shares_t,
        &n_shares_2t,
        session_id,
        network,
    )
    .await;

    let result = timeout(
        Duration::from_secs(5),
        join_all(nodes.iter_mut().map(|node| async move {
            let store = node
                .preprocess
                .ran_dou_sha
                .get_or_create_store(session_id, node.id)
                .await
                .unwrap();

            loop {
                let store = store.lock().await;
                if store.state == RanDouShaState::Finished {
                    break;
                }
                store
                    .computed_r_shares_degree_t
                    .iter()
                    .zip(&store.computed_r_shares_degree_2t)
                    .for_each(|(s_t, s_2t)| {
                        assert_eq!(s_t.degree, t);
                        assert_eq!(s_2t.degree, 2 * t);
                        assert_eq!(s_t.id, node.id);
                        assert_eq!(s_2t.id, node.id);
                    });
                sleep(Duration::from_millis(10)).await;
            }
        })),
    )
    .await;

    assert!(
        result.is_ok(),
        "RanDouSha did not complete within the timeout"
    );
}

#[tokio::test]
async fn ransha_e2e() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;
    let session_id = SessionId::new(ProtocolType::Ransha, SessionId::pack_slot(123, 0, 0), 111);

    //Setup
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);
    // create global nodes
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        111,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    // spawn tasks to process received messages
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    // init all ransha nodes
    initialize_global_nodes_ransha(nodes.clone(), session_id, network).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let result = timeout(
        Duration::from_secs(5),
        join_all(nodes.iter_mut().map(|node| async move {
            let store = node
                .preprocess
                .share_gen
                .get_or_create_store(session_id, node.id)
                .await
                .unwrap();

            loop {
                let store = store.lock().await;
                if store.state == RanShaState::Finished {
                    break;
                }
                store.computed_r_shares.iter().for_each(|s_t| {
                    assert_eq!(s_t.degree, t);
                    assert_eq!(s_t.id, node.id);
                });
                assert_eq!(store.computed_r_shares.len(), n_parties);
                sleep(Duration::from_millis(10)).await;
            }
        })),
    )
    .await;

    assert!(result.is_ok(), "RanSha did not complete within the timeout");
}

#[tokio::test]
async fn test_input_protocol_e2e() {
    setup_tracing();
    let n = 4;
    let t = 1;
    let clientid: Vec<ClientId> = vec![100];
    let input_values: Vec<Fr> = vec![Fr::from(10), Fr::from(20)];
    let mask_values: Vec<Fr> = vec![Fr::from(11), Fr::from(21)];

    //Setup network
    let (net, server_recv, mut client_net, mut client_recv) = test_setup(n, clientid.clone());
    //Generate local shares
    let local_shares = generate_independent_shares(&mask_values, t, n);

    // Set up InputServers/InputClient
    let mut client =
        InputClient::<Fr, Avid<SessionId>>::new(clientid[0], n, t, 111, input_values.clone())
            .unwrap();
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n,
        t,
        0,
        0,
        111,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        clientid.clone(),
    );

    //Receive at server
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        server_recv,
        nodes.clone(),
        net.clone(),
        Some(clientid.clone()),
    );
    //Receive at client
    let net_clone2 = client_net.remove(&clientid[0]).unwrap();
    let client_inboxes = client_recv.remove(&clientid[0]).unwrap();

    // tag each receiver with the sender node id
    let inbox: Vec<(SenderId, tokio::sync::mpsc::Receiver<Vec<u8>>)> = client_inboxes
        .into_iter()
        .enumerate()
        .map(|(from, r)| (SenderId::Node(from), r))
        .collect();

    // fan-in so we preserve (sender, msg)
    let mut merged_rx = fan_in_inboxes(inbox);
    tokio::spawn(async move {
        while let Some(received) = merged_rx.recv().await {
            let SenderId::Node(sender) = received.0 else {
                continue;
            };
            let wrapped: WrappedMessage = match wire_format::deserialize(&received.1) {
                Ok(w) => w,
                Err(_) => continue,
            };
            match wrapped {
                WrappedMessage::Input(msg) => {
                    match client.process(sender, msg, net_clone2.clone()).await {
                        Ok(_) => {}
                        Err(e) => eprintln!("Processing error : {}", e),
                    }
                }
                _ => continue,
            }
        }
    });

    //Initialize input servers
    for (i, node) in nodes.iter_mut().enumerate() {
        match node
            .preprocess
            .input
            .init(clientid[0], local_shares[i].clone(), 2, net[i].clone())
            .await
        {
            Ok(_) => {}
            Err(e) => {
                eprint!("{e}");
            }
        }
    }

    // Check final result: each server should have m_i = input_i
    let mut recovered_shares = vec![vec![]; input_values.len()];
    for server in &mut nodes {
        let shares = server
            .preprocess
            .input
            .wait_for_all_inputs(Duration::MAX)
            .await
            .expect("input error");
        let server_shares = shares.get(&clientid[0]).unwrap();
        for (i, s) in server_shares.iter().enumerate() {
            recovered_shares[i].push(s.clone());
        }
    }
    for (i, secret) in input_values.iter().enumerate() {
        let shares: Vec<ShamirShare<Fr, 1, Robust>> = recovered_shares[i].iter().cloned().collect();
        let (_, r) = RobustShare::recover_secret(&shares, n, t).unwrap();
        assert_eq!(r, *secret);
    }
}

#[tokio::test]
async fn gen_masks_for_input_e2e() {
    setup_tracing();
    //----------------------------------------SETUP PARAMETERS----------------------------------------
    let n_parties = 4;
    let t = 1;
    let session_id = SessionId::new(ProtocolType::Ransha, SessionId::pack_slot(123, 0, 0), 111);
    let clientid: Vec<ClientId> = vec![100];
    let input_values: Vec<Fr> = vec![Fr::from(10), Fr::from(20)];
    //Setup the network for servers and client
    let (network, receivers, mut client_net, mut client_recv) =
        test_setup(n_parties, clientid.clone());

    //----------------------------------------SETUP NODES----------------------------------------
    //Create global nodes for InputServers
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        111,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        clientid.clone(),
    );
    //Create nodes for InputClient
    let mut client = InputClient::<Fr, Avid<SessionId>>::new(
        clientid[0],
        n_parties,
        t,
        111,
        input_values.clone(),
    )
    .unwrap();

    //----------------------------------------RECIEVE----------------------------------------
    //At servers
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        Some(clientid.clone()),
    );
    //At client
    let net_clone2 = client_net.remove(&clientid[0]).unwrap();
    let client_inboxes = client_recv.remove(&clientid[0]).unwrap();

    // tag each receiver with the sender node id
    let inbox: Vec<(SenderId, tokio::sync::mpsc::Receiver<Vec<u8>>)> = client_inboxes
        .into_iter()
        .enumerate()
        .map(|(from, r)| (SenderId::Node(from), r))
        .collect();

    // fan-in so we preserve (sender, msg)
    let mut merged_rx = fan_in_inboxes(inbox);
    tokio::spawn(async move {
        while let Some(received) = merged_rx.recv().await {
            let SenderId::Node(sender) = received.0 else {
                continue;
            };
            let wrapped: WrappedMessage = match wire_format::deserialize(&received.1) {
                Ok(w) => w,
                Err(_) => continue,
            };
            match wrapped {
                WrappedMessage::Input(msg) => {
                    match client.process(sender, msg, net_clone2.clone()).await {
                        Ok(_) => {}
                        Err(e) => eprintln!("Processing error : {}", e),
                    }
                }
                _ => continue,
            }
        }
    });

    //----------------------------------------RUN PROTOCOL----------------------------------------
    //Run nodes for Share generation
    initialize_global_nodes_ransha(nodes.clone(), session_id, network.clone()).await;
    let result = timeout(
        Duration::from_secs(5),
        join_all(nodes.iter_mut().map(|node| async move {
            let store = node
                .preprocess
                .share_gen
                .get_or_create_store(session_id, node.id)
                .await
                .unwrap();

            loop {
                let store = store.lock().await;
                if store.state == RanShaState::Finished {
                    info!("Ransha ended");
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })),
    )
    .await;
    assert!(result.is_ok(), "RanSha did not complete within the timeout");

    //Run nodes for inputting
    for (i, node) in nodes.iter_mut().enumerate() {
        let local_store = node
            .preprocess
            .share_gen
            .get_or_create_store(session_id, node.id)
            .await
            .unwrap();
        let local_shares = local_store.lock().await.protocol_output.clone();
        match node
            .preprocess
            .input
            .init(clientid[0], local_shares, 2, network[i].clone())
            .await
        {
            Ok(_) => {}
            Err(e) => {
                eprint!("{e}");
            }
        }
    }

    //----------------------------------------VALIDATE VALUES----------------------------------------
    //Check final result: each server should have m_i = input_i
    let mut recovered_shares = vec![vec![]; input_values.len()];
    for server in &mut nodes {
        let shares = server
            .preprocess
            .input
            .wait_for_all_inputs(Duration::from_millis(100))
            .await
            .expect("input error");
        let server_shares = shares.get(&clientid[0]).unwrap();
        for (i, s) in server_shares.iter().enumerate() {
            recovered_shares[i].push(s.clone());
        }
    }
    for (i, secret) in input_values.iter().enumerate() {
        let shares: Vec<ShamirShare<Fr, 1, Robust>> = recovered_shares[i].iter().cloned().collect();
        let (_, r) = RobustShare::recover_secret(&shares, n_parties, t).unwrap();
        assert_eq!(r, *secret);
    }
}

//----------------------------------------MUL----------------------------------------

#[tokio::test]
async fn mul_e2e() {
    setup_tracing();
    //----------------------------------------SETUP PARAMETERS----------------------------------------
    let n_parties = 4;
    let t = 1;
    let mut rng = test_rng();
    let no_of_multiplication = 5;

    //Setup
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);
    //Generate triples
    let (_, triple) = construct_e2e_input_mul(n_parties, no_of_multiplication, t);

    // Prepare inputs for multiplication
    let mut x_values = Vec::new();
    let mut y_values = Vec::new();

    let mut x_inputs_per_node = vec![Vec::new(); n_parties];
    let mut y_inputs_per_node = vec![Vec::new(); n_parties];

    for _i in 0..no_of_multiplication {
        let x_value = Fr::rand(&mut rng);
        x_values.push(x_value);
        let y_value = Fr::rand(&mut rng);
        y_values.push(y_value);

        let shares_x = RobustShare::compute_shares(x_value, n_parties, t, None, &mut rng).unwrap();
        let shares_y = RobustShare::compute_shares(y_value, n_parties, t, None, &mut rng).unwrap();

        for p in 0..n_parties {
            x_inputs_per_node[p].push(shares_x[p].clone());
            y_inputs_per_node[p].push(shares_y[p].clone());
        }
    }

    //----------------------------------------SETUP NODES----------------------------------------
    // create global nodes
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        111,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    //----------------------------------------RECIEVE----------------------------------------
    // spawn tasks to process received messages
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    //----------------------------------------RUN PROTOCOL----------------------------------------
    //Load the triples
    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        node.preprocessing_material
            .lock()
            .await
            .add(Some(triple[pid].clone()), None, None);
    }

    // init all nodes
    let (fin_send, mut fin_recv) = mpsc::channel::<(usize, Vec<RobustShare<Fr>>)>(100);
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let fin_send = fin_send.clone();
        let x_shares = x_inputs_per_node[pid].clone();
        let y_shares = y_inputs_per_node[pid].clone();

        let handle = tokio::spawn(async move {
            {
                let final_shares = node
                    .mul(x_shares.clone(), y_shares.clone(), net[pid].clone())
                    .await
                    .expect("mul failed");
                fin_send.send((pid, final_shares)).await.unwrap();
            }
        });
        handles.push(handle);
    }

    // Wait for all mul tasks to finish
    futures::future::join_all(handles).await;

    let mut final_results = HashMap::<usize, Vec<RobustShare<Fr>>>::new();
    while let Some((id, final_shares)) = fin_recv.recv().await {
        final_results.insert(id, final_shares);
        if final_results.len() == n_parties {
            // check final_shares consist of correct shares
            for (id, mul_shares) in &final_results {
                assert_eq!(mul_shares.len(), no_of_multiplication);
                let _ = mul_shares.iter().map(|mul_share| {
                    assert_eq!(mul_share.degree, t);
                    assert_eq!(mul_share.id, *id);
                });
            }
            break;
        }
    }

    //----------------------------------------VALIDATE VALUES----------------------------------------

    let mut per_multiplication_shares: Vec<Vec<RobustShare<Fr>>> =
        vec![Vec::new(); no_of_multiplication];

    for pid in 0..n_parties {
        for i in 0..no_of_multiplication {
            per_multiplication_shares[i].push(final_results.get(&pid).unwrap()[i].clone());
        }
    }

    for i in 0..no_of_multiplication {
        let shares_for_i = per_multiplication_shares[i][0..=(2 * t)].to_vec();
        let (_, z_rec) =
            RobustShare::recover_secret(&shares_for_i, n_parties, t).expect("interpolate failed");
        let expected = x_values[i] * y_values[i];

        assert_eq!(z_rec, expected, "multiplication mismatch at index {}", i);
    }
}

#[tokio::test]
async fn mul_e2e_with_preprocessing() {
    setup_tracing();
    //----------------------------------------SETUP PARAMETERS----------------------------------------
    let n_parties = 4;
    let t = 1;
    let no_of_triples = 2 * t + 1;
    let clientid: Vec<ClientId> = vec![100, 200];
    let input_values: Vec<Fr> = vec![Fr::from(10), Fr::from(20)];
    let no_of_multiplications = 2; // 10*10, 20*20

    //Setup
    let (network, receivers, client_net, client_recv) = test_setup(n_parties, clientid.clone());

    //----------------------------------------SETUP NODES----------------------------------------
    // create global nodes
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        no_of_triples,
        2,
        111,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![clientid[0]],
    );
    for node in nodes.iter_mut() {
        node.params.add_mul_ops(no_of_multiplications);
        // The input protocol's masks are drawn straight out of the pool below
        // (`take_random_shares(2)` -> `InputServer::init`), so they are declared
        // rather than derived from an operation.
        node.params.add_rand_ops(2);
    }

    //Create Clients
    let mut clients =
        create_clients::<Fr, Avid<SessionId>>(clientid.clone(), n_parties, t, 111, input_values, 2);

    //----------------------------------------RECIEVE----------------------------------------
    //At servers
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        Some(clientid.clone()),
    );

    //At client
    receive_client(client_recv, clients.clone(), client_net);

    //----------------------------------------RUN PREPROCESSING----------------------------------------
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let mut rng = StdRng::from_rng(OsRng).unwrap();

        let handle = tokio::spawn(async move {
            {
                node.run_preprocessing(net[pid].clone(), &mut rng)
                    .await
                    .expect("Preprocessing failed");
            }
        });
        handles.push(handle);
    }

    futures::future::join_all(handles).await;

    //----------------------------------------RUN INPUT----------------------------------------
    for (i, node) in nodes.iter_mut().enumerate() {
        let local_shares = node
            .preprocessing_material
            .lock()
            .await
            .take_random_shares(2)
            .unwrap();
        match node
            .preprocess
            .input
            .init(clientid[0], local_shares, 2, network[i].clone())
            .await
        {
            Ok(_) => {}
            Err(e) => {
                eprint!("{e}");
            }
        }
    }

    //----------------------------------------RUN MULTIPLICATION----------------------------------------

    let mut handles = Vec::new();
    let (fin_send, mut fin_recv) = mpsc::channel::<(usize, Vec<RobustShare<Fr>>)>(100);
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let fin_send = fin_send.clone();

        let (x_shares, y_shares) = {
            let input_store = node
                .preprocess
                .input
                .wait_for_all_inputs(Duration::from_millis(500))
                .await
                .expect("input error");
            let inputs = input_store.get(&clientid[0]).unwrap();
            (
                vec![inputs[0].clone(), inputs[1].clone()],
                vec![inputs[0].clone(), inputs[1].clone()],
            )
        };

        let handle = tokio::spawn(async move {
            {
                let final_shares = node
                    .mul(x_shares.clone(), y_shares.clone(), net[pid].clone())
                    .await
                    .expect("mul failed");
                fin_send.send((pid, final_shares)).await.unwrap();
            }
        });
        handles.push(handle);
    }

    // Wait for all mul tasks to finish
    futures::future::join_all(handles).await;

    let mut final_results = HashMap::<usize, Vec<RobustShare<Fr>>>::new();
    while let Some((id, final_shares)) = fin_recv.recv().await {
        final_results.insert(id, final_shares);
        if final_results.len() == n_parties {
            // check final_shares consist of correct shares
            for (id, mul_shares) in &final_results {
                assert_eq!(mul_shares.len(), no_of_multiplications);
                let _ = mul_shares.iter().map(|mul_share| {
                    assert_eq!(mul_share.degree, t);
                    assert_eq!(mul_share.id, *id);
                });
            }
            break;
        }
    }

    //----------------------------------------VALIDATE VALUES----------------------------------------

    let output_clientid: ClientId = 200;
    // Each server sends its output shares
    for (i, server) in nodes.iter().enumerate() {
        let net = network.clone();
        let shares_mult_for_node = final_results.get(&i).unwrap();

        match server
            .output
            .init(
                output_clientid,
                shares_mult_for_node.clone(),
                no_of_multiplications,
                net[i].clone(),
            )
            .await
        {
            Ok(_) => {}
            Err(e) => eprintln!("Server init error: {e}"),
        }
    }

    // Collect reconstructed result
    let recovered = match clients
        .get_mut(&output_clientid)
        .unwrap()
        .output
        .wait_for_output(Duration::from_millis(1000))
        .await
    {
        Err(e) => panic!("Client failed to reconstruct output: {e}"),
        Ok(output) => output,
    };
    let output_values = vec![Fr::from(100), Fr::from(400)];
    assert!(
        output_values == recovered,
        "Recovered output {:?} not equal to expected values {:?}",
        recovered,
        output_values
    );
}

//----------------------------------------PREPROCESSING----------------------------------------

#[tokio::test]
async fn preprocessing_e2e() {
    setup_tracing();
    //----------------------------------------SETUP PARAMETERS----------------------------------------
    let n_parties = 4;
    let t = 1;
    let no_of_triples = 7;
    let no_of_randomshares = 4;
    let instance_id = 111;
    let n_randbit = 4;
    let n_prandint = 4;

    //Setup
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    //----------------------------------------SETUP NODES----------------------------------------
    // create global nodes
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        no_of_triples,
        no_of_randomshares,
        instance_id,
        n_randbit,
        n_prandint,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    for node in nodes.iter_mut() {
        // RandBit's MulPub pipeline consumes one zero-sharing per bit; `extra_demand`
        // has no positional slot for it above, so it's set directly here.
        node.params.extra_demand.zero_shares = n_randbit;
    }

    //----------------------------------------RECIEVE----------------------------------------
    // spawn tasks to process received messages
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    //----------------------------------------RUN PROTOCOL----------------------------------------

    // init all nodes
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let mut rng = StdRng::from_rng(OsRng).unwrap();

        let handle = tokio::spawn(async move {
            {
                node.run_preprocessing(net[pid].clone(), &mut rng)
                    .await
                    .expect("Preprocessing failed");
            }
        });
        handles.push(handle);
    }

    // Wait for all mul tasks to finish
    futures::future::join_all(handles).await;
    std::thread::sleep(std::time::Duration::from_millis(300));

    //----------------------------------------VALIDATE VALUES----------------------------------------

    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        let len = node.preprocessing_material.lock().await.length();
        let n_triples = len.beaver_triples;
        let n_shares = len.random_shr;
        let n_randbit = len.randbit;
        // no_of_triples=7 is rounded up to a multiple of group_size (2t+1=3) -> 9. RandBit now
        // squares via MulPub rather than a Beaver triple, so it consumes no triples at all --
        // all 9 survive. It still draws one random share per output from the shared pool (no
        // auto top-up), leaving 4-4=0 random shares behind. Its degree-2t zero-sharings are
        // topped up by `ensure_zero_shares` and fully consumed, so that pool ends empty too.
        // PRandInt is no longer a pre-generated pool (each operation derives its own masks
        // on demand, keyed by its own SessionId — see mask-index agreement fix), so there is
        // nothing left to assert about its depth here.
        assert_eq!(n_triples, 9);
        assert_eq!(n_shares, 0);
        assert_eq!(len.zero_shares, 0);
        assert_eq!(n_randbit, 4);
    }
}

#[tokio::test]
async fn test_rand_bit() {
    setup_tracing();

    let n_parties = 4;
    let t = 1;
    let mut rng = test_rng();
    let session_id = SessionId::new(ProtocolType::RandBit, SessionId::pack_slot(123, 0, 0), 111);
    let no_of_rand_bits = 2;

    //Setup
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    // RandBit runs directly in the node's field `F` (`Fr` here) and squares via MulPub, so each
    // bit needs a degree-`2t` sharing of zero to re-randomise the opening of `a^2` rather than a
    // Beaver triple.
    let mut per_party_zero_shares: Vec<Vec<RobustShare<Fr>>> = vec![Vec::new(); n_parties];
    for _ in 0..no_of_rand_bits {
        let zero_shares =
            RobustShare::compute_shares(Fr::from(0u64), n_parties, 2 * t, None, &mut rng).unwrap();
        for pid in 0..n_parties {
            per_party_zero_shares[pid].push(zero_shares[pid].clone());
        }
    }

    // assumes each party holds shares of some secrets
    let mut a = Vec::new();
    let mut shares_a = Vec::new();
    let mut shares_zero = Vec::new();
    for _ in 0..no_of_rand_bits {
        let a_value = Fr::rand(&mut rng);
        a.push(a_value);
        let shares = RobustShare::compute_shares(a_value, n_parties, t, None, &mut rng).unwrap();
        shares_a.push(shares);
        let zero_shares =
            RobustShare::compute_shares(Fr::from(0u64), n_parties, 2 * t, None, &mut rng).unwrap();
        shares_zero.push(zero_shares);
    }

    //----------------------------------------SETUP NODES----------------------------------------
    // create global nodes
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        no_of_rand_bits,
        no_of_rand_bits,
        111,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    //----------------------------------------RECIEVE----------------------------------------
    // spawn tasks to process received messages
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    // init all nodes
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        let mut rand_bit_node = node.preprocess.rand_bit;
        let net = network[pid].clone();

        // Prepare the input shares for this party
        let mut a_value = Vec::new();
        let mut zero_value = Vec::new();
        for i in 0..no_of_rand_bits {
            a_value.push(shares_a[i][pid].clone());
            zero_value.push(shares_zero[i][pid].clone());
        }
        assert!(a_value.len() == no_of_rand_bits);

        let zero_shares = per_party_zero_shares[pid].clone();

        let handle = tokio::spawn(async move {
            {
                rand_bit_node
                    .init(
                        a_value,
                        zero_shares,
                        session_id,
                        Duration::from_secs(30),
                        net.clone(),
                    )
                    .await
                    .expect("rand bit init failed");
            }
        });
        handles.push(handle);
    }

    // Wait for all tasks to finish
    futures::future::join_all(handles).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    //----------------------------------------VALIDATE VALUES----------------------------------------

    let mut bit_shares = Vec::new();
    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        let store = node
            .preprocess
            .rand_bit
            .storage
            .lock()
            .await
            .get(&session_id)
            .map(|(_, _, arc)| arc.clone());
        if let Some(store) = store {
            let store_lock = store.lock().await;
            let protocol_output = store_lock.protocol_output.clone();
            assert!(protocol_output.is_some());
            bit_shares.push(protocol_output.unwrap().clone());
        }
    }
    let mut bit_share0 = Vec::new();
    let mut bit_share1 = Vec::new();
    for i in 0..n_parties {
        bit_share0.push(bit_shares[i][0].clone());
        bit_share1.push(bit_shares[i][1].clone());
    }
    let bit0 = RobustShare::recover_secret(&bit_share0, n_parties, t)
        .unwrap()
        .1;
    println!("recovered bit: {}", bit0);
    // check if bit is 0 or 1
    assert!(bit0 == Fr::ZERO || bit0 == Fr::ONE);

    let bit1 = RobustShare::recover_secret(&bit_share1, n_parties, t)
        .unwrap()
        .1;
    println!("recovered bit: {}", bit1);
    // check if bit is 0 or 1
    assert!(bit1 == Fr::ZERO || bit1 == Fr::ONE);
}
//----------------------------------------MUL----------------------------------------

#[tokio::test]
async fn fpmul_e2e() {
    setup_tracing();
    //----------------------------------------SETUP PARAMETERS----------------------------------------
    let n_parties = 4;
    let t = 1;
    let mut rng = test_rng();
    let no_of_multiplication = 1;

    //Setup
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    // Prepare inputs for multiplication
    let k = 16; // total bitlength
    let m = 4; // fractional bits to truncate
    let precision = FixedPointPrecision::new(k, m);
    let mut a_fix = Vec::new();
    let mut b_fix = Vec::new();

    //x = 5.5 * 2^4=88, y = 3.25 * 2^4=52
    //x*y = 17.875 * 2^8 = 4576
    //17.875 * 2^8/2^4 = 4576/2^4
    //17.875 * 2^4 = 286
    let x = RobustShare::compute_shares(Fr::from(88), n_parties, t, None, &mut rng).unwrap();
    let y = RobustShare::compute_shares(Fr::from(52), n_parties, t, None, &mut rng).unwrap();
    for i in 0..n_parties {
        a_fix.push(SecretFixedPoint::new_with_precision(
            x[i].clone(),
            precision,
        ));
        b_fix.push(SecretFixedPoint::new_with_precision(
            y[i].clone(),
            precision,
        ));
    }

    let (_, triple) = construct_e2e_input_mul(n_parties, no_of_multiplication, t);
    let mut r_bits = vec![Vec::new(); n_parties];
    for j in 0..m {
        let x = RobustShare::compute_shares(Fr::from((j % 2) as u64), n_parties, t, None, &mut rng)
            .unwrap();
        for (i, share) in x.iter().enumerate() {
            r_bits[i].push(share.clone());
        }
    }
    //----------------------------------------SETUP NODES----------------------------------------
    // create global nodes
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        111,
        0,
        0,
        precision,
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    // `mul_fixed` now derives its PRandInt mask directly from PRSS under its own SessionId
    // (mask-index agreement fix) rather than drawing from a pre-loaded pool, so every node
    // needs installed PRSS keys before it can run.
    let dealt = crate::utils::prss_utils::deal_keys(n_parties, t, &mut rng);
    for (pid, node) in nodes.iter_mut().enumerate() {
        let keys = stoffelcrypto::honeybadger::prss::prss::PrssKeys::<Fr>::new(
            pid,
            n_parties,
            t,
            &dealt[pid],
        )
        .unwrap();
        node.preprocess.prand_int.install_prss_keys(keys).await;
    }

    //----------------------------------------RECIEVE----------------------------------------
    // spawn tasks to process received messages
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    //----------------------------------------RUN PROTOCOL----------------------------------------
    //Load
    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        node.preprocessing_material.lock().await.add(
            Some(triple[pid].clone()),
            None,
            Some(r_bits[pid].clone()),
        );
    }

    // init all nodes
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let a = a_fix[pid].clone();
        let b = b_fix[pid].clone();

        let handle = tokio::spawn(async move {
            node.mul_fixed(a, b, net[pid].clone())
                .await
                .expect("mul failed")
        });
        handles.push(handle);
    }

    // wait for all tasks and collect their results
    let output_fixed: Vec<_> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.expect("task panicked"))
        .collect();

    std::thread::sleep(std::time::Duration::from_millis(200));

    //----------------------------------------VALIDATE VALUES----------------------------------------

    let shares: Vec<_> = output_fixed
        .iter()
        .map(|s| {
            assert_eq!(*s.precision(), precision);
            s.value().clone()
        })
        .collect();
    let (_, rec) = RobustShare::recover_secret(&shares, n_parties, t).expect("interpolate failed");
    assert_eq!(rec, Fr::from(286));
}

#[tokio::test]
async fn fpmul_e2e_with_preprocessing() {
    setup_tracing();
    //----------------------------------------SETUP PARAMETERS----------------------------------------
    let n_parties = 4;
    let t = 1;
    let instance_id = 111;
    let mut rng = test_rng();
    let k = 16; // total bitlength
    let m = 4; // fractional bits to truncate
    let precision = FixedPointPrecision::new(k, m);
    let n_triples = 1 + m; // 1 (fpmul) + m(no of random bits)
    let n_random_shares = m; // no of random bits
    let n_randbit = m;
    let n_prandint = 1;

    //Setup
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    // Prepare inputs for multiplication

    let mut a_fix = Vec::new();
    let mut b_fix = Vec::new();

    //x = 5.5 * 2^4=88, y = 3.25 * 2^4=52
    //x*y = 17.875 * 2^8 = 4576
    //17.875 * 2^8/2^4 = 4576/2^4
    //17.875 * 2^4 = 286
    let x = RobustShare::compute_shares(Fr::from(88), n_parties, t, None, &mut rng).unwrap();
    let y = RobustShare::compute_shares(Fr::from(52), n_parties, t, None, &mut rng).unwrap();
    for i in 0..n_parties {
        a_fix.push(SecretFixedPoint::new_with_precision(
            x[i].clone(),
            precision,
        ));
        b_fix.push(SecretFixedPoint::new_with_precision(
            y[i].clone(),
            precision,
        ));
    }

    //----------------------------------------SETUP NODES----------------------------------------
    // create global nodes
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        n_triples,
        n_random_shares,
        instance_id,
        n_randbit,
        n_prandint,
        precision,
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    // `mul_fixed` now derives its PRandInt mask directly from PRSS under its own SessionId
    // (mask-index agreement fix) rather than drawing from a pre-loaded pool, so every node
    // needs installed PRSS keys before it can run. `deal_keys` is the test-only centralized
    // dealer (see prss_utils) — real nodes run `setup_prss_keys` over the network instead.
    let dealt = crate::utils::prss_utils::deal_keys(n_parties, t, &mut rng);
    for (pid, node) in nodes.iter_mut().enumerate() {
        // RandBit's MulPub pipeline consumes one zero-sharing per bit; `extra_demand`
        // has no positional slot for it above, so it's set directly here.
        node.params.extra_demand.zero_shares = n_randbit;
        let keys = stoffelcrypto::honeybadger::prss::prss::PrssKeys::<Fr>::new(
            pid,
            n_parties,
            t,
            &dealt[pid],
        )
        .unwrap();
        node.preprocess.prand_int.install_prss_keys(keys).await;
    }

    //----------------------------------------RECIEVE----------------------------------------
    // spawn tasks to process received messages
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    //----------------------------------------RUN PROTOCOL----------------------------------------

    // init all nodes
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let a = a_fix[pid].clone();
        let b = b_fix[pid].clone();

        let handle = tokio::spawn(async move {
            node.mul_fixed(a, b, net[pid].clone())
                .await
                .expect("mul failed")
        });
        handles.push(handle);
    }

    // wait for all tasks and collect their results
    let output_fixed: Vec<_> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.expect("task panicked"))
        .collect();

    std::thread::sleep(std::time::Duration::from_millis(100));

    //----------------------------------------VALIDATE VALUES----------------------------------------

    let shares: Vec<_> = output_fixed
        .iter()
        .map(|s| {
            assert_eq!(*s.precision(), precision);
            s.value().clone()
        })
        .collect();
    let (_, rec) = RobustShare::recover_secret(&shares, n_parties, t).expect("interpolate failed");
    assert_eq!(rec, Fr::from(286));
}

#[tokio::test]
async fn add_fixed_e2e() {
    setup_tracing();
    //----------------------------------------SETUP PARAMETERS----------------------------------------
    let n_parties = 4;
    let t = 1;
    let instance_id = 200;
    let mut rng = test_rng();
    let k = 16;
    let m = 4;
    let precision = FixedPointPrecision::new(k, m);

    // Setup fake network
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    //----------------------------------------PREPARE INPUTS----------------------------------------
    // Example: x = 5.5 * 2^4 = 88, y = 3.25 * 2^4 = 52 → expected (x + y) / 2^4 = 8.75
    let x = RobustShare::compute_shares(Fr::from(88u64), n_parties, t, None, &mut rng).unwrap();
    let y = RobustShare::compute_shares(Fr::from(52u64), n_parties, t, None, &mut rng).unwrap();

    let mut a_fix = Vec::new();
    let mut b_fix = Vec::new();

    for i in 0..n_parties {
        a_fix.push(SecretFixedPoint::new_with_precision(
            x[i].clone(),
            precision,
        ));
        b_fix.push(SecretFixedPoint::new_with_precision(
            y[i].clone(),
            precision,
        ));
    }

    //----------------------------------------SETUP NODES----------------------------------------
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        instance_id,
        0,
        0,
        precision,
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    // Receiver loop
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    //----------------------------------------RUN ADDITION----------------------------------------
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        let x = a_fix[pid].clone();
        let y = b_fix[pid].clone();

        handles.push(tokio::spawn(async move {
            MPCTypeOps::<Fr, RobustShare<Fr>, FakeNetwork>::add_fixed(&node, vec![x], vec![y])
                .await
                .expect("add_fixed failed")
        }));
    }

    let results = futures::future::join_all(handles).await;
    let output_fixed: Vec<_> = results.into_iter().map(|r| r.unwrap()[0].clone()).collect();

    //----------------------------------------VALIDATE----------------------------------------
    let shares: Vec<_> = output_fixed.iter().map(|s| s.value().clone()).collect();
    let (_, rec) = RobustShare::recover_secret(&shares, n_parties, t).unwrap();

    // Expected: (88 + 52) = 140
    assert_eq!(rec, Fr::from(140u64));
}

#[tokio::test]
async fn sub_fixed_e2e() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;
    let instance_id = 201;
    let mut rng = test_rng();
    let precision = FixedPointPrecision::new(16, 4);

    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    // Example: x = 9.5 * 2^4 = 152, y = 2.25 * 2^4 = 36 → expected = (116) / 2^4 = 7.25
    let x = RobustShare::compute_shares(Fr::from(152u64), n_parties, t, None, &mut rng).unwrap();
    let y = RobustShare::compute_shares(Fr::from(36u64), n_parties, t, None, &mut rng).unwrap();

    let mut a_fix = Vec::new();
    let mut b_fix = Vec::new();
    for i in 0..n_parties {
        a_fix.push(SecretFixedPoint::new_with_precision(
            x[i].clone(),
            precision,
        ));
        b_fix.push(SecretFixedPoint::new_with_precision(
            y[i].clone(),
            precision,
        ));
    }

    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        instance_id,
        0,
        0,
        precision,
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        let x = a_fix[pid].clone();
        let y = b_fix[pid].clone();

        handles.push(tokio::spawn(async move {
            MPCTypeOps::<Fr, RobustShare<Fr>, FakeNetwork>::sub_fixed(&node, vec![x], vec![y])
                .await
                .expect("sub failed")
        }));
    }

    let results = futures::future::join_all(handles).await;
    let output_fixed: Vec<_> = results.into_iter().map(|r| r.unwrap()[0].clone()).collect();

    let shares: Vec<_> = output_fixed.iter().map(|s| s.value().clone()).collect();
    let (_, rec) = RobustShare::recover_secret(&shares, n_parties, t).unwrap();

    assert_eq!(rec, Fr::from(116u64)); // 152 - 36
}

#[tokio::test]
async fn add_int_e2e() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;
    let instance_id = 202;
    let mut rng = test_rng();

    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    let bitlen = 8;
    let x = RobustShare::compute_shares(Fr::from(7u64), n_parties, t, None, &mut rng).unwrap();
    let y = RobustShare::compute_shares(Fr::from(11u64), n_parties, t, None, &mut rng).unwrap();

    let mut a_int = Vec::new();
    let mut b_int = Vec::new();
    for i in 0..n_parties {
        a_int.push(SecretInt::new(x[i].clone(), bitlen));
        b_int.push(SecretInt::new(y[i].clone(), bitlen));
    }

    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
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

    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        let x = a_int[pid].clone();
        let y = b_int[pid].clone();

        handles.push(tokio::spawn(async move {
            MPCTypeOps::<Fr, RobustShare<Fr>, FakeNetwork>::add_int(&node, vec![x], vec![y])
                .await
                .expect("add_int failed")
        }));
    }

    let results = futures::future::join_all(handles).await;
    let output_int: Vec<_> = results.into_iter().map(|r| r.unwrap()[0].clone()).collect();

    let shares: Vec<_> = output_int.iter().map(|s| s.share().clone()).collect();
    let (_, rec) = RobustShare::recover_secret(&shares, n_parties, t).unwrap();

    assert_eq!(rec, Fr::from(18u64)); // 7 + 11
}

#[tokio::test]
async fn sub_int_e2e() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;
    let instance_id = 203;
    let mut rng = test_rng();

    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    let bitlen = 16;
    let x = RobustShare::compute_shares(Fr::from(50u64), n_parties, t, None, &mut rng).unwrap();
    let y = RobustShare::compute_shares(Fr::from(20u64), n_parties, t, None, &mut rng).unwrap();

    let mut a_int = Vec::new();
    let mut b_int = Vec::new();
    for i in 0..n_parties {
        a_int.push(SecretInt::new(x[i].clone(), bitlen));
        b_int.push(SecretInt::new(y[i].clone(), bitlen));
    }

    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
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

    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        let x = a_int[pid].clone();
        let y = b_int[pid].clone();

        handles.push(tokio::spawn(async move {
            MPCTypeOps::<Fr, RobustShare<Fr>, FakeNetwork>::sub_int(&node, vec![x], vec![y])
                .await
                .expect("sub_int failed")
        }));
    }

    let results = futures::future::join_all(handles).await;
    let output_int: Vec<_> = results.into_iter().map(|r| r.unwrap()[0].clone()).collect();

    let shares: Vec<_> = output_int.iter().map(|s| s.share().clone()).collect();
    let (_, rec) = RobustShare::recover_secret(&shares, n_parties, t).unwrap();

    assert_eq!(rec, Fr::from(30u64)); // 50 - 20
}

#[tokio::test]
async fn mul_int_e2e_with_preprocessing() {
    setup_tracing();

    //----------------------------------------SETUP PARAMETERS----------------------------------------
    let n_parties = 4;
    let t = 1;
    let instance_id = 777;
    let bitlen = 8; // int8 example
    let mut rng = test_rng();

    // we will compute:  7 * 6 = 42
    let x_val = Fr::from(7u64);
    let y_val = Fr::from(6u64);

    //Setup network
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    //----------------------------------------SETUP NODES----------------------------------------
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        /*beaver triples*/ 2, // safe for one mul
        /*random shares */ 2,
        instance_id,
        /*randbit*/ 0,
        /*prandint*/ 0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    for node in nodes.iter_mut() {
        node.params.add_mul_ops(1);
    }

    //----------------------------------------SECRET-SHARE INPUTS----------------------------------------
    let x_shares = RobustShare::compute_shares(x_val, n_parties, t, None, &mut rng).unwrap();
    let y_shares = RobustShare::compute_shares(y_val, n_parties, t, None, &mut rng).unwrap();

    let mut secret_x = Vec::new();
    let mut secret_y = Vec::new();

    for i in 0..n_parties {
        secret_x.push(SecretInt::new(x_shares[i].clone(), bitlen));
        secret_y.push(SecretInt::new(y_shares[i].clone(), bitlen));
    }

    //----------------------------------------RECEIVE LOOP----------------------------------------
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    //----------------------------------------RUN PREPROCESSING----------------------------------------
    let mut pre_handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let mut r = StdRng::from_rng(OsRng).unwrap();
        pre_handles.push(tokio::spawn(async move {
            node.run_preprocessing(net[pid].clone(), &mut r)
                .await
                .unwrap();
        }));
    }
    futures::future::join_all(pre_handles).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    //----------------------------------------RUN mul_int----------------------------------------
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let x = secret_x[pid].clone();
        let y = secret_y[pid].clone();

        handles.push(tokio::spawn(async move {
            let out = node
                .mul_int(vec![x], vec![y], net[pid].clone())
                .await
                .unwrap();
            out[0].clone()
        }));
    }

    let out = futures::future::join_all(handles).await;
    let outputs: Vec<SecretInt<Fr, RobustShare<Fr>>> =
        out.into_iter().map(|v| v.unwrap()).collect();

    //----------------------------------------RECONSTRUCT & ASSERT----------------------------------------
    let shares: Vec<RobustShare<Fr>> = outputs.iter().map(|v| v.share().clone()).collect();
    let (_, rec) = RobustShare::recover_secret(&shares, n_parties, t).unwrap();

    assert_eq!(rec, Fr::from(42u64)); // 7 * 6
}

//----------------------------------------DIV----------------------------------------

#[tokio::test]
async fn fpdiv_const_e2e() {
    setup_tracing();
    //----------------------------------------SETUP PARAMETERS----------------------------------------
    let n_parties = 4;
    let t = 1;
    let mut rng = test_rng();

    //Setup
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    // Prepare inputs for division
    let k = 16; // total bitlength
    let m = 4; // fractional bits
    let precision = FixedPointPrecision::new(k, m);

    let mut a_fix = Vec::new();
    let mut denom_fix = Vec::new();

    // x = 5.5 -> 5.5 * 2^4 = 88
    // d = 2.0 -> 2.0 * 2^4 = 32
    // x/d = 2.75 -> scaled = 2.75 * 2^4 = 44

    let x_shares = RobustShare::compute_shares(Fr::from(88), n_parties, t, None, &mut rng).unwrap();

    // denom is *public*, but each party needs ClearFixedPoint
    let denom_clear = ClearFixedPoint::new_with_precision(Fr::from(32u64), precision);

    for i in 0..n_parties {
        a_fix.push(SecretFixedPoint::new_with_precision(
            x_shares[i].clone(),
            precision,
        ));
        denom_fix.push(denom_clear.clone());
    }

    // ----------------------------------------PREPROCESSING INPUTS----------------------------------------
    // RandBits: m bits
    let mut r_bits = vec![Vec::new(); n_parties];
    for j in 0..m {
        let bit_shares =
            RobustShare::compute_shares(Fr::from((j % 2) as u64), n_parties, t, None, &mut rng)
                .unwrap();
        for (i, share) in bit_shares.iter().enumerate() {
            r_bits[i].push(share.clone());
        }
    }

    //----------------------------------------SETUP NODES----------------------------------------
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        222,
        0,
        0,
        // Sizing the mask pool from the precision is what makes it cover the `2k - m`-bit value
        // `div_with_const_fixed` feeds into TruncPr; passing a narrower precision here is the
        // misconfiguration `fpdiv_const_rejects_undersized_prandint_mask` exercises.
        precision,
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    // `div_with_const_fixed` now derives its PRandInt mask directly from PRSS under its own
    // SessionId (mask-index agreement fix) rather than drawing from a pre-loaded pool, so every
    // node needs installed PRSS keys before it can run.
    let dealt = crate::utils::prss_utils::deal_keys(n_parties, t, &mut rng);
    for (pid, node) in nodes.iter_mut().enumerate() {
        let keys = stoffelcrypto::honeybadger::prss::prss::PrssKeys::<Fr>::new(
            pid,
            n_parties,
            t,
            &dealt[pid],
        )
        .unwrap();
        node.preprocess.prand_int.install_prss_keys(keys).await;
    }

    //----------------------------------------RECEIVE LOOP----------------------------------------
    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    //----------------------------------------LOAD PREPROCESSING----------------------------------------
    for pid in 0..n_parties {
        let node = nodes[pid].clone();
        node.preprocessing_material.lock().await.add(
            None, // No Beaver triple needed
            None,
            Some(r_bits[pid].clone()), // RandBit[]
        );
    }

    //----------------------------------------RUN PROTOCOL----------------------------------------
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let a = a_fix[pid].clone();
        let d = denom_fix[pid].clone();

        let handle = tokio::spawn(async move {
            node.div_with_const_fixed(a, d, net[pid].clone())
                .await
                .expect("division failed")
        });
        handles.push(handle);
    }

    // wait for all nodes
    let output_fixed: Vec<_> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.expect("task panicked"))
        .collect();

    std::thread::sleep(std::time::Duration::from_millis(200));

    //----------------------------------------VALIDATE RESULT----------------------------------------
    let shares: Vec<_> = output_fixed
        .iter()
        .map(|s| {
            assert_eq!(*s.precision(), precision);
            s.value().clone()
        })
        .collect();

    let (_, rec) = RobustShare::recover_secret(&shares, n_parties, t).expect("interpolate failed");

    // 2.75 * 2^4 = 44
    assert_eq!(rec, Fr::from(44u64));
}

#[tokio::test]
async fn fpdiv_const_rejects_undersized_prandint_mask() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;
    let mut rng = test_rng();

    let (network, _receivers, _, _) = test_setup(n_parties, vec![]);

    let k = 16;
    let m = 4;
    let precision = FixedPointPrecision::new(k, m);
    let value_bits = 2 * k - m;

    // Size the node for one extra fractional bit: `2k - (m + 1)` is exactly one bit shy of the
    // `2k - m` the values actually carry, so the pool delivers `MIN_STATISTICAL_SECURITY - 1`.
    // The check runs before any preprocessing or network activity, so no protocol material is
    // needed to reach it.
    let too_narrow = FixedPointPrecision::new(k, m + 1);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        223,
        0,
        0,
        too_narrow,
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    let x_shares = RobustShare::compute_shares(Fr::from(88), n_parties, t, None, &mut rng).unwrap();
    let a = SecretFixedPoint::new_with_precision(x_shares[0].clone(), precision);
    let denom = ClearFixedPoint::new_with_precision(Fr::from(32u64), precision);

    let mut node = nodes[0].clone();
    let err = node
        .div_with_const_fixed(a, denom, network[0].clone())
        .await
        .expect_err("division must refuse to run below the statistical security floor");

    let rendered = format!("{err:?}");
    assert!(
        rendered.contains("InsufficientStatisticalSecurity"),
        "expected InsufficientStatisticalSecurity, got {rendered}"
    );
    // One bit short, so exactly one bit below the floor -- and the error must say so rather
    // than just naming a width, since the delivered margin is the thing that matters.
    assert!(
        rendered.contains(&format!("delivered: {}", MIN_STATISTICAL_SECURITY - 1)),
        "error should report the delivered margin, got {rendered}"
    );
    assert!(
        rendered.contains(&format!("value_bits: {value_bits}")),
        "error should report the value width {value_bits}, got {rendered}"
    );
}

/// `div_fixed`'s FXDiv step 3 runs `TruncPr(a·w, 2k, f)` — the same truncation as
/// `mul_fixed`/`div_with_const_fixed`, masking `2k - f`. The Div reveal check must
/// size for that, not the narrower `k - 1` it used before: at the node precision
/// those agree, but when the operands' precision is wider than the pool, `2k - f`
/// exceeds `k - 1` and the old check let an undersized mask through. Mirrors
/// `fpdiv_const_rejects_undersized_prandint_mask`: the node is sized one bit shy of
/// `2k - f`, so the check must report exactly `MIN_STATISTICAL_SECURITY - 1`.
#[tokio::test]
async fn fpdiv_rejects_undersized_step3_mask() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;
    let mut rng = test_rng();

    let (network, _receivers, _, _) = test_setup(n_parties, vec![]);

    let k = 16;
    let m = 4;
    let precision = FixedPointPrecision::new(k, m);
    let value_bits = 2 * k - m; // step 3's TruncPr masks 2k - f

    // One fractional bit too wide for the pool: 2k - (m+1) is one bit shy of the
    // 2k - m the step-3 reveal needs. The old k-1 check (= 15 here) would have
    // delivered MIN + 12 and passed; the corrected 2k - f check catches it.
    let too_narrow = FixedPointPrecision::new(k, m + 1);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        223,
        0,
        0,
        too_narrow,
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );

    let x_shares = RobustShare::compute_shares(Fr::from(88), n_parties, t, None, &mut rng).unwrap();
    let y_shares = RobustShare::compute_shares(Fr::from(32), n_parties, t, None, &mut rng).unwrap();
    let a = SecretFixedPoint::new_with_precision(x_shares[0].clone(), precision);
    let b = SecretFixedPoint::new_with_precision(y_shares[0].clone(), precision);

    let mut node = nodes[0].clone();
    let err = node
        .div_fixed(a, b, network[0].clone())
        .await
        .expect_err("division must refuse to run below the statistical security floor");

    let rendered = format!("{err:?}");
    assert!(
        rendered.contains("InsufficientStatisticalSecurity"),
        "expected InsufficientStatisticalSecurity, got {rendered}"
    );
    assert!(
        rendered.contains(&format!("delivered: {}", MIN_STATISTICAL_SECURITY - 1)),
        "error should report the delivered margin, got {rendered}"
    );
    assert!(
        rendered.contains(&format!("value_bits: {value_bits}")),
        "error should report the value width {value_bits}, got {rendered}"
    );
}

/// PRSS key setup end to end: one RISS run establishes the keys, after which every party derives
/// its PRandInt masks locally and they still reconstruct as a valid degree-`t` sharing.
///
/// This is the property the whole PRSS change rests on — that RISS, run once, produces key
/// material good enough that no further communication is needed for masks.
#[tokio::test]
async fn prss_setup_from_riss_then_local_masks() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;
    let instance_id = 111;

    let (network, receivers, _, _) = test_setup(n_parties, vec![]);
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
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

    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    // Key setup: the one and only time these nodes talk about PRandInt.
    let mut handles = Vec::new();
    for (pid, node) in nodes.iter().enumerate() {
        let mut node = node.clone();
        let net = network[pid].clone();
        handles.push(tokio::spawn(async move {
            node.setup_prss_keys(net).await.expect("prss setup");
            node
        }));
    }
    for (pid, handle) in handles.into_iter().enumerate() {
        nodes[pid] = handle.await.unwrap();
        assert!(
            nodes[pid].prss_keys_installed().await,
            "node {pid} has no keys"
        );
    }

    // From here on, masks are derived with no messages at all.
    let count = 5;
    let bits = nodes[0].params.mask_bits();
    let sid = SessionId::new(
        ProtocolType::PRandInt,
        SessionId::pack_slot(0, 0, 0),
        instance_id,
    );
    let mut per_party: Vec<Vec<RobustShare<Fr>>> = Vec::with_capacity(n_parties);
    for node in &nodes {
        per_party.push(
            node.preprocess
                .prand_int
                .generate_prss_at(sid, 0, count, bits)
                .await
                .unwrap(),
        );
    }

    for i in 0..count {
        let shares: Vec<RobustShare<Fr>> =
            (0..n_parties).map(|p| per_party[p][i].clone()).collect();
        let (coeffs, secret) = RobustShare::recover_secret(&shares, n_parties, t)
            .unwrap_or_else(|e| panic!("mask {i} failed to reconstruct: {e:?}"));
        assert!(coeffs.len() <= t + 1, "mask {i} is not a degree-t sharing");
        assert_eq!(coeffs[0], secret);
    }

    // Two distinct sets of keys must not collide: a second instance derives different masks.
    let other_sid = SessionId::new(
        ProtocolType::PRandInt,
        SessionId::pack_slot(0, 0, 0),
        instance_id + 1,
    );
    let other = nodes[0]
        .preprocess
        .prand_int
        .generate_prss_at(other_sid, 0, count, bits)
        .await
        .unwrap();
    assert_ne!(other, per_party[0]);
}

/// Regression test for the RISS bootstrap gate: two concurrent clones of the same party racing
/// `setup_prss_keys` must not each run an independent RISS session. `PRandIntNode::prss` used to
/// be a plain (non-Arc) field, so two clones calling `setup_prss_keys` around the same time would
/// both see "no keys yet," both run RISS, and whichever installed last would silently win —
/// different honest parties could then end up with keys from *different* RISS runs, since RISS
/// folds fresh randomness every time. `prss` is now `Arc<Mutex<_>>` and `setup_prss_keys` holds
/// that lock across the whole round-trip, so the second clone blocks on the lock and, once the
/// first finishes, observes keys already installed and never runs RISS itself.
///
/// Observable proxy for "only one RISS run happened": if two independent runs had occurred, the
/// two racing clones would almost certainly install numerically different (valid but distinct)
/// keys, so their later mask derivations would disagree. A shared gate makes them identical.
#[tokio::test]
async fn setup_prss_keys_concurrent_clones_do_not_race() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;
    let instance_id = 444;

    let (network, receivers, _, _) = test_setup(n_parties, vec![]);
    let nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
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

    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    // Party 0 races two clones of itself into setup_prss_keys. Parties 1..n run their own setup
    // normally, exactly once each, so the n-party RISS exchange still has one well-formed
    // counterpart session to complete against.
    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let net = network[pid].clone();
        if pid == 0 {
            for _ in 0..2 {
                let mut racer = nodes[0].clone();
                let net = net.clone();
                handles.push(tokio::spawn(async move {
                    racer.setup_prss_keys(net).await.expect("prss setup");
                    racer
                }));
            }
        } else {
            let mut node = nodes[pid].clone();
            handles.push(tokio::spawn(async move {
                node.setup_prss_keys(net).await.expect("prss setup");
                node
            }));
        }
    }
    let finished: Vec<_> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.expect("task panicked"))
        .collect();

    // finished[0] and finished[1] are party 0's two racing clones.
    let count = 4;
    let bits = finished[0].params.mask_bits();
    let sid = SessionId::new(
        ProtocolType::PRandInt,
        SessionId::pack_slot(0, 0, 0),
        instance_id,
    );
    let masks_a = finished[0]
        .preprocess
        .prand_int
        .generate_prss_at(sid, 0, count, bits)
        .await
        .unwrap();
    let masks_b = finished[1]
        .preprocess
        .prand_int
        .generate_prss_at(sid, 0, count, bits)
        .await
        .unwrap();
    assert_eq!(
        masks_a, masks_b,
        "racing clones installed different PRSS keys -- the bootstrap gate did not hold"
    );
}

async fn fpdiv_e2e_run(a_bar: i128, b_bar: i128, k: usize, f: usize, expected: f64, tol: f64) {
    setup_tracing();
    let n_parties = 4;
    let t = 1;

    let precision = FixedPointPrecision::new(k, f);

    let a_shares = share_signed_fixed(a_bar, n_parties, t);
    let b_shares = share_signed_fixed(b_bar, n_parties, t);

    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        333,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    for node in nodes.iter_mut() {
        // Declared workload only — the two PreMulC bundles at pk=k-1 and every
        // raw pool size come from `demand_for_fpdiv`.
        node.params.add_fpdiv_ops(k, f, 1);
    }

    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let a = SecretFixedPoint::new_with_precision(a_shares[pid].clone(), precision);
        let b = SecretFixedPoint::new_with_precision(b_shares[pid].clone(), precision);
        handles.push(tokio::spawn(async move {
            node.div_fixed(a, b, net[pid].clone())
                .await
                .expect("division failed")
        }));
    }

    let outputs: Vec<_> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.expect("task panicked"))
        .collect();

    std::thread::sleep(std::time::Duration::from_millis(200));

    let c_shares: Vec<_> = outputs
        .iter()
        .map(|(c, _)| {
            assert_eq!(*c.precision(), precision);
            c.value().clone()
        })
        .collect();
    let z_shares: Vec<_> = outputs.iter().map(|(_, z)| z.clone()).collect();

    let (_, c_val) =
        RobustShare::recover_secret(&c_shares, n_parties, t).expect("interpolate c failed");
    let (_, z_val) =
        RobustShare::recover_secret(&z_shares, n_parties, t).expect("interpolate z failed");

    assert_eq!(z_val, Fr::from(0u64), "z must be 0 for b != 0");
    let c_real = field_to_signed_real(c_val, f);
    let rel_err = (c_real - expected).abs() / expected.abs();
    assert!(
        rel_err < tol,
        "FpDiv({a_bar}/{b_bar}) = {c_real}, expected {expected}, relative error {rel_err} exceeds tolerance"
    );
}

#[tokio::test]
async fn fpdiv_e2e() {
    // a=6.0 (96), b=2.0 (32) -> c ~= 3.0, at precision (16, 4).
    fpdiv_e2e_run(96, 32, 16, 4, 3.0, 0.2).await;
}

#[tokio::test]
async fn fpdiv_e2e_divide_by_neg_one() {
    // Divisor integer rep b̄ = -1 is all-ones in two's complement — AppRec's v
    // collapsed to 0 there in the old formula, returning a spurious 1/b = 0 (so
    // c = a*w = 0). Regression: a=1.0 (16) / (-1/16 = -0.0625) must give -16.0.
    fpdiv_e2e_run(16, -1, 16, 4, -16.0, 0.2).await;
}

//----------------------------------------COMPARISON----------------------------------------

/// Drives one `ltz_int` call through the real preprocessing path and checks
/// the reconstructed result is 1 for negative inputs, 0 otherwise.
async fn ltz_int_e2e_run(u_bar: i128, k: usize) {
    setup_tracing();
    let n_parties = 4;
    let t = 1;

    let a_shares = share_signed_fixed(u_bar, n_parties, t);
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    // The only preprocessing configuration is the declared workload; every
    // pool size is derived from it by `run_preprocessing`.
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        333,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    for node in nodes.iter_mut() {
        node.params.add_ltz_ops(k, 1);
    }

    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let a = SecretInt::new(a_shares[pid].clone(), k);
        handles.push(tokio::spawn(async move {
            node.ltz_int(a, net[pid].clone()).await.expect("ltz failed")
        }));
    }

    let outputs: Vec<_> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.expect("task panicked"))
        .collect();

    let shares: Vec<_> = outputs.iter().map(|s| s.share().clone()).collect();
    let (_, val) = RobustShare::recover_secret(&shares, n_parties, t).expect("interpolate failed");
    let expected = if u_bar < 0 {
        Fr::from(1u64)
    } else {
        Fr::from(0u64)
    };
    assert_eq!(val, expected, "ltz_int({u_bar}, k={k})");
}

#[tokio::test]
async fn ltz_int_e2e_negative() {
    ltz_int_e2e_run(-5, 8).await;
}

#[tokio::test]
async fn ltz_int_e2e_positive() {
    ltz_int_e2e_run(5, 8).await;
}

#[tokio::test]
async fn ltz_int_e2e_zero() {
    ltz_int_e2e_run(0, 8).await;
}

/// Drives one `eqz_int` call through the real preprocessing path and checks
/// the reconstructed result is 1 for zero, 0 otherwise.
async fn eqz_int_e2e_run(a_val: u64, k: usize) {
    setup_tracing();
    let n_parties = 4;
    let t = 1;

    let a_shares = share_signed_fixed(a_val as i128, n_parties, t);
    let (network, receivers, _, _) = test_setup(n_parties, vec![]);

    // As in `ltz_int_e2e_run`: declare the workload, derive the rest.
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        333,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    for node in nodes.iter_mut() {
        node.params.add_eqz_ops(k, 1);
    }

    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    let mut handles = Vec::new();
    for pid in 0..n_parties {
        let mut node = nodes[pid].clone();
        let net = network.clone();
        let a = SecretInt::new(a_shares[pid].clone(), k);
        handles.push(tokio::spawn(async move {
            node.eqz_int(a, net[pid].clone()).await.expect("eqz failed")
        }));
    }

    let outputs: Vec<_> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.expect("task panicked"))
        .collect();

    let shares: Vec<_> = outputs.iter().map(|s| s.share().clone()).collect();
    let (_, val) = RobustShare::recover_secret(&shares, n_parties, t).expect("interpolate failed");
    let expected = if a_val == 0 {
        Fr::from(1u64)
    } else {
        Fr::from(0u64)
    };
    assert_eq!(val, expected, "eqz_int({a_val}, k={k})");
}

#[tokio::test]
async fn eqz_int_e2e_zero() {
    eqz_int_e2e_run(0, 8).await;
}

#[tokio::test]
async fn eqz_int_e2e_nonzero() {
    eqz_int_e2e_run(42, 8).await;
}

/// One node serving `x < 0` at several integer widths, as an ordinary program
/// holding both an `int8` and an `int16` would.
///
/// Note this is *not* a comparison between operands of different widths — that
/// is rejected outright by `SecretInt` (`IncompatibleIntegerBitLength`), the
/// same way C requires an explicit cast. Each call below is self-contained and
/// unary.
///
/// What is actually under test is the PreMulC pool: `ltz_int(k)` consumes a
/// bundle sized `pk = k-1`, so these calls want pk=7, pk=15, then pk=7 again.
/// The pool must hold both widths at once, and coming back to pk=7 must not
/// discard the pk=15 stock — the widths are bucketed precisely so neither is
/// thrown away.
#[tokio::test]
async fn ltz_int_e2e_pool_serves_several_widths() {
    setup_tracing();
    let n_parties = 4;
    let t = 1;

    let (network, receivers, _, _) = test_setup(n_parties, vec![]);
    let mut nodes = create_global_nodes::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        n_parties,
        t,
        0,
        0,
        333,
        0,
        0,
        unused_precision(),
        MIN_STATISTICAL_SECURITY,
        Duration::from_secs(30),
        vec![],
    );
    // Both widths declared up front — this is what a single stored bit-length
    // could not express, and it provisions PreMulC bundles at pk=7 and pk=15.
    //
    // PRSS keys are installed directly here (rather than relying on run_preprocessing's
    // auto-bootstrap) because this test calls ltz_int three times, re-cloning `nodes[pid]`
    // fresh each time: `prss` is a plain (non-Arc) field on PRandIntNode, so a key install
    // that happens inside one iteration's spawned clone never propagates back to the stored
    // `nodes[pid]` the next iteration clones from. Installing before any cloning sidesteps it.
    let mut rng = test_rng();
    let dealt = crate::utils::prss_utils::deal_keys(n_parties, t, &mut rng);
    for (pid, node) in nodes.iter_mut().enumerate() {
        node.params.add_ltz_ops(8, 2);
        node.params.add_ltz_ops(16, 1);
        let keys = stoffelcrypto::honeybadger::prss::prss::PrssKeys::<Fr>::new(
            pid,
            n_parties,
            t,
            &dealt[pid],
        )
        .unwrap();
        node.preprocess.prand_int.install_prss_keys(keys).await;
    }

    receive::<Fr, Avid<SessionId>, RobustShare<Fr>, FakeNetwork>(
        receivers,
        nodes.clone(),
        network.clone(),
        None,
    );

    // (value, bit width, expected LTZ result)
    for (u_bar, k, expected) in [
        (-5i128, 8usize, 1u64),
        (-300i128, 16usize, 1u64),
        (7i128, 8usize, 0u64),
    ] {
        let a_shares = share_signed_fixed(u_bar, n_parties, t);
        let mut handles = Vec::new();
        for pid in 0..n_parties {
            let mut node = nodes[pid].clone();
            let net = network.clone();
            let a = SecretInt::new(a_shares[pid].clone(), k);
            handles.push(tokio::spawn(async move {
                node.ltz_int(a, net[pid].clone()).await.expect("ltz failed")
            }));
        }
        let outputs: Vec<_> = futures::future::join_all(handles)
            .await
            .into_iter()
            .map(|r| r.expect("task panicked"))
            .collect();
        let shares: Vec<_> = outputs.iter().map(|s| s.share().clone()).collect();
        let (_, val) =
            RobustShare::recover_secret(&shares, n_parties, t).expect("interpolate failed");
        assert_eq!(val, Fr::from(expected), "ltz_int({u_bar}, k={k})");
    }
}
