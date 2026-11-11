use super::*;

const TEST_DIR_BASE: &str = "tmp/bitcoind_indexer/";

// the RGB wallet syncs through bitcoind while LDK keeps its default chain sync: on-chain transfers
// and a channel with an RGB payment work as they do with an electrum indexer
#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn bitcoind_indexer() {
    initialize();

    let test_dir_node1 = format!("{TEST_DIR_BASE}node1");
    let test_dir_node2 = format!("{TEST_DIR_BASE}node2");
    let test_dir_node3 = format!("{TEST_DIR_BASE}node3");
    let node1_addr = start_node_bitcoind(&test_dir_node1, NODE1_PEER_PORT).await;
    let node2_addr = start_node_bitcoind(&test_dir_node2, NODE2_PEER_PORT).await;
    // node 3 keeps using electrum, to check the two indexers interoperate
    let (node3_addr, _) = start_node(&test_dir_node3, NODE3_PEER_PORT, false).await;

    // check the indexer URL API: bitcoind is only detected with credentials
    let res = check_indexer_url_res(
        node1_addr,
        BITCOIND_URL_REGTEST,
        Some(bitcoind_auth_regtest()),
    )
    .await;
    let res = check_response_is_ok(res)
        .await
        .json::<CheckIndexerUrlResponse>()
        .await
        .unwrap();
    assert!(matches!(res.indexer_protocol, IndexerProtocol::Bitcoind));
    let res = check_indexer_url_res(node1_addr, BITCOIND_URL_REGTEST, None).await;
    assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN);
    let res = check_indexer_url_res(
        node1_addr,
        BITCOIND_URL_REGTEST,
        Some(BitcoindAuth::UserPass {
            username: s!("user"),
            password: s!("wrong"),
        }),
    )
    .await;
    assert_eq!(res.status(), reqwest::StatusCode::FORBIDDEN);

    fund_and_create_utxos(node1_addr, None).await;
    fund_and_create_utxos(node2_addr, None).await;
    fund_and_create_utxos(node3_addr, None).await;

    let asset_id = issue_asset_nia(node1_addr).await.asset_id;

    // on-chain transfer between two bitcoind-backed wallets
    let invoice = rgb_invoice(node2_addr, None, false).await;
    send_asset(
        node1_addr,
        &asset_id,
        Assignment::Fungible(100),
        &invoice,
        None,
    )
    .await;
    mine(false);
    refresh_transfers(node2_addr).await;
    refresh_transfers(node2_addr).await;
    refresh_transfers(node1_addr).await;
    assert_eq!(asset_balance_spendable(node1_addr, &asset_id).await, 900);
    assert_eq!(asset_balance_spendable(node2_addr, &asset_id).await, 100);

    // on-chain transfer from a bitcoind-backed wallet to an electrum-backed one
    let invoice = rgb_invoice(node3_addr, None, false).await;
    send_asset(
        node2_addr,
        &asset_id,
        Assignment::Fungible(40),
        &invoice,
        None,
    )
    .await;
    mine(false);
    refresh_transfers(node3_addr).await;
    refresh_transfers(node3_addr).await;
    refresh_transfers(node2_addr).await;
    assert_eq!(asset_balance_spendable(node2_addr, &asset_id).await, 60);
    assert_eq!(asset_balance_spendable(node3_addr, &asset_id).await, 40);

    // RGB channel between the two bitcoind-backed nodes
    let node1_pubkey = node_info(node1_addr).await.pubkey;
    let node2_pubkey = node_info(node2_addr).await.pubkey;
    let channel = open_channel(
        node1_addr,
        &node2_pubkey,
        Some(NODE2_PEER_PORT),
        None,
        None,
        Some(600),
        Some(&asset_id),
    )
    .await;
    assert_eq!(asset_balance_spendable(node1_addr, &asset_id).await, 300);

    keysend_with_ln_balance(
        node1_addr,
        node2_addr,
        &node2_pubkey,
        Some(6000000),
        Some(&asset_id),
        Some(150),
        Some(600),
        Some(0),
    )
    .await;
    keysend_with_ln_balance(
        node2_addr,
        node1_addr,
        &node1_pubkey,
        None,
        Some(&asset_id),
        Some(50),
        Some(150),
        Some(450),
    )
    .await;

    close_channel(node1_addr, &channel.channel_id, &node2_pubkey, false).await;
    wait_for_balance(node1_addr, &asset_id, 800).await;
    wait_for_balance(node2_addr, &asset_id, 160).await;
}

// LDK can't sync its transactions through bitcoind: unlocking with the bitcoind of the RGB wallet
// as the LDK indexer too is refused saying so, and leaves the node locked
#[cfg(feature = "transaction-sync")]
#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn bitcoind_transaction_sync() {
    initialize();

    let test_dir_node1 = format!("{TEST_DIR_BASE}transaction_sync/node1");
    let (node1_addr, node1_password) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;
    lock(node1_addr).await;

    let res = unlock_res_with(
        node1_addr,
        &node1_password,
        LdkChainSync::TransactionSync {
            indexer_url: BITCOIND_URL_REGTEST.to_string(),
        },
        BITCOIND_URL_REGTEST.to_string(),
        Some(bitcoind_auth_regtest()),
    )
    .await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::FORBIDDEN,
        "LDK transaction-sync needs an electrum or esplora indexer, not bitcoind",
        "InvalidIndexer",
    )
    .await;

    unlock(node1_addr, &node1_password).await;
    node_info(node1_addr).await;
}
