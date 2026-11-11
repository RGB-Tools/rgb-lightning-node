use super::*;

const TEST_DIR_BASE: &str = "tmp/funding_media_withheld/";

/// A channel initiator funding a channel with an asset the acceptor doesn't know has to send its
/// media too, as the acceptor needs them to accept the funding. When it withholds them, the
/// acceptor must refuse the funding without storing it, so that an initiator can't grow the
/// acceptor's storage by repeating such fundings.
#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn funding_media_withheld() {
    initialize();

    let test_dir_node1 = format!("{TEST_DIR_BASE}node1");
    let test_dir_node2 = format!("{TEST_DIR_BASE}node2");
    let (node1_addr, _) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;
    let (node2_addr, _) = start_node(&test_dir_node2, NODE2_PEER_PORT, false).await;

    fund_and_create_utxos(node1_addr, None).await;
    fund_and_create_utxos(node2_addr, None).await;

    let node1_pubkey = node_info(node1_addr).await.pubkey;

    let asset_id = issue_asset_cfa(node1_addr, Some("README.md"))
        .await
        .asset_id;

    // node1 funds the channel without sending the asset media
    let _withhold_guard = NodeOverrideGuard::set(&WITHHOLD_FUNDING_MEDIA_ON_NODE, &node1_pubkey);

    // node2 refuses the funding
    open_refused_channel(node1_addr, node2_addr, &asset_id).await;

    // node2 refused the channel because of the missing media, not for another reason
    assert!(ldk_log_lines(&test_dir_node2)
        .iter()
        .any(|l| l.contains("Missing RGB media file")));

    // the funding was refused before node2's wallet accepted the consignment: rgb-lib logs this
    // once the transfer is committed to the stock, where a refused funding would leave its
    // contract and transfer for nothing
    assert!(!rgb_lib_log_lines(&test_dir_node2)
        .iter()
        .any(|l| l.contains("Accept transfer completed")));
}
