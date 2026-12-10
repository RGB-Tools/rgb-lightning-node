use super::*;

const TEST_DIR_BASE: &str = "tmp/funding_inflation_right/";

/// A channel initiator controls the funding consignment, so it can assign to the funding output
/// an IFA inflation right instead of the channel asset amount. This used to hit an `unreachable!`
/// on the acceptor, panicking it (and, with the panic hook, exiting the whole process). The
/// acceptor must reject the funding, without storing it, and stay alive.
#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn funding_inflation_right() {
    initialize();

    let test_dir_node1 = format!("{TEST_DIR_BASE}node1");
    let test_dir_node2 = format!("{TEST_DIR_BASE}node2");
    let (node1_addr, _) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;
    let (node2_addr, _) = start_node(&test_dir_node2, NODE2_PEER_PORT, false).await;

    fund_and_create_utxos(node1_addr, None).await;
    fund_and_create_utxos(node2_addr, None).await;

    let node1_pubkey = node_info(node1_addr).await.pubkey;

    let asset_id = issue_asset_ifa(node1_addr).await.asset_id;

    // node1 funds the channel with an inflation right in place of the channel asset amount
    let _force_guard =
        NodeOverrideGuard::set(&FORCE_FUNDING_INFLATION_RIGHT_ON_NODE, &node1_pubkey);

    // node2 refuses the funding, staying alive: with the panic it would have stopped handling its
    // peers
    open_refused_channel(node1_addr, node2_addr, &asset_id).await;

    // node2 refused the channel because of the inflation right, not for another reason
    assert!(ldk_log_lines(&test_dir_node2)
        .iter()
        .any(|l| l.contains("Unsupported RGB assignment for funding: InflationRight")));

    // the funding was refused before node2's wallet accepted the consignment: rgb-lib logs this
    // once the transfer is committed to the stock, where a refused funding would leave its
    // contract and transfer for nothing, letting an initiator grow the acceptor's storage at will
    assert!(!rgb_lib_log_lines(&test_dir_node2)
        .iter()
        .any(|l| l.contains("Accept transfer completed")));
}
