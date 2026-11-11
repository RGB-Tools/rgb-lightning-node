use super::*;

const TEST_DIR_BASE: &str = "tmp/evm_chains/";

async fn unlock_evm_chains_res(
    node_address: SocketAddr,
    password: &str,
    evm_chains: HashMap<u64, EvmChain>,
) -> Response {
    println!("unlocking node {node_address} with EVM chains");
    let mut payload = unlock_req(password);
    payload.evm_chains = evm_chains;
    reqwest::Client::new()
        .post(format!("http://{node_address}/unlock"))
        .json(&payload)
        .send()
        .await
        .unwrap()
}

// the EVM chains provided when unlocking are checked before the node comes up, a failed check
// leaving it locked
#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn invalid() {
    initialize();

    let test_dir_node1 = format!("{TEST_DIR_BASE}node1");
    let (node1_addr, node1_password) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;
    lock(node1_addr).await;

    // a minimum lock window above the maximum one
    let evm_chains = HashMap::from([(
        1,
        EvmChain {
            rpc_url: s!("http://127.0.0.1:1"),
            min_mint_lock_blocks: 10,
            max_mint_lock_blocks: 5,
        },
    )]);
    let res = unlock_evm_chains_res(node1_addr, &node1_password, evm_chains).await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::BAD_REQUEST,
        "Invalid EVM chain: chain ID 1",
        "InvalidEvmChain",
    )
    .await;

    // an RPC endpoint that cannot be reached
    let evm_chains = HashMap::from([(
        1,
        EvmChain {
            rpc_url: s!("http://127.0.0.1:1"),
            min_mint_lock_blocks: 5,
            max_mint_lock_blocks: 10,
        },
    )]);
    let res = unlock_evm_chains_res(node1_addr, &node1_password, evm_chains).await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::FORBIDDEN,
        "Invalid EVM RPC URL",
        "InvalidEvmRpcUrl",
    )
    .await;

    // without EVM chains the node unlocks
    unlock(node1_addr, &node1_password).await;
    node_info(node1_addr).await;
}

// a working EVM RPC endpoint passes the checks of going online, the node unlocking with it
#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn valid() {
    initialize();

    let test_dir_node1 = format!("{TEST_DIR_BASE}valid/node1");
    let (node1_addr, node1_password) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;
    lock(node1_addr).await;

    let (rpc_url, rpc_requests) = serve_evm_rpc(1, Arc::new(AtomicBool::new(true)));
    let evm_chains = HashMap::from([(
        1,
        EvmChain {
            rpc_url,
            min_mint_lock_blocks: 5,
            max_mint_lock_blocks: 10,
        },
    )]);
    let res = unlock_evm_chains_res(node1_addr, &node1_password, evm_chains).await;
    check_response_is_ok(res).await;
    node_info(node1_addr).await;
    // going online is what checked the endpoint
    assert!(rpc_requests.load(Ordering::SeqCst) > 0);
}

// EVM chains are needed only to validate BFA assets, so an EVM RPC endpoint being down must not
// make the acceptor refuse channels funded with assets of other schemas
#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn rpc_down_colored_funding() {
    initialize();

    let test_dir_node1 = format!("{TEST_DIR_BASE}rpc_down/node1");
    let test_dir_node2 = format!("{TEST_DIR_BASE}rpc_down/node2");
    let (node1_addr, _) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;
    let (node2_addr, node2_password) = start_node(&test_dir_node2, NODE2_PEER_PORT, false).await;

    // node2 is unlocked with an EVM chain whose RPC endpoint works, then goes down
    let rpc_up = Arc::new(AtomicBool::new(true));
    let (rpc_url, rpc_requests) = serve_evm_rpc(1, rpc_up.clone());
    lock(node2_addr).await;
    let evm_chains = HashMap::from([(
        1,
        EvmChain {
            rpc_url,
            min_mint_lock_blocks: 5,
            max_mint_lock_blocks: 10,
        },
    )]);
    let res = unlock_evm_chains_res(node2_addr, &node2_password, evm_chains).await;
    check_response_is_ok(res).await;
    rpc_up.store(false, Ordering::SeqCst);
    // going online checked the endpoint, nothing else is expected to use it from here on
    let rpc_requests_online = rpc_requests.load(Ordering::SeqCst);
    assert!(rpc_requests_online > 0);

    fund_and_create_utxos(node1_addr, None).await;
    fund_and_create_utxos(node2_addr, None).await;

    let node2_pubkey = node_info(node2_addr).await.pubkey;
    let asset_id = issue_asset_nia(node1_addr).await.asset_id;

    let channel = open_channel(
        node1_addr,
        &node2_pubkey,
        Some(NODE2_PEER_PORT),
        None,
        None,
        Some(100),
        Some(&asset_id),
    )
    .await;
    assert_eq!(channel.asset_local_amount, Some(100));
    // the channel didn't open by tolerating a failed request: the endpoint was never contacted
    assert_eq!(rpc_requests.load(Ordering::SeqCst), rpc_requests_online);
}
