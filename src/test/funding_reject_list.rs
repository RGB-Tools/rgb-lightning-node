use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use axum::http::StatusCode;
use rgb_lib::ContractId;

use crate::utils::hex_str;

use super::*;

const TEST_DIR_BASE: &str = "tmp/funding_reject_list/";

/// The reject list of a contract is part of its validity, so the acceptor must refuse a channel
/// funded with assets the issuer has rejected, as it does for any other incoming transfer.
#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn funding_reject_list() {
    initialize();

    let test_dir_node1 = format!("{TEST_DIR_BASE}node1");
    let test_dir_node2 = format!("{TEST_DIR_BASE}node2");
    let (node1_addr, _) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;
    let (node2_addr, _) = start_node(&test_dir_node2, NODE2_PEER_PORT, false).await;

    fund_and_create_utxos(node1_addr, None).await;
    fund_and_create_utxos(node2_addr, None).await;

    // the issuance allocation is the genesis output with assignment type 4000 (asset) and index 0,
    // the genesis operation ID having the same bytes as the contract ID: the reject list URL is
    // committed in the genesis, so the server has to be started before knowing the asset ID
    let rejected_opout = Arc::new(Mutex::new(None::<String>));
    let rejected_opout_srv = rejected_opout.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let router = axum::Router::new().route(
        "/reject_list",
        axum::routing::get(move || {
            let requests = requests.clone();
            let rejected_opout = rejected_opout_srv.clone();
            async move {
                // the first request is the initiator checking the inputs of the funding transfer:
                // serving it an empty list models an initiator funding the channel with rejected
                // assets, either ignoring the reject list or having checked it before the issuer
                // rejected them
                if requests.fetch_add(1, Ordering::SeqCst) == 0 {
                    return String::new();
                }
                rejected_opout
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|o| format!("{o}\n"))
                    .unwrap_or_default()
            }
        }),
    );
    let list_addr = serve_on_own_thread(router);

    let asset_id = issue_asset_ifa_with_reject_list(node1_addr, list_addr).await;
    let contract_id = ContractId::from_str(&asset_id).unwrap();
    *rejected_opout.lock().unwrap() =
        Some(format!("{}/4000/0", hex_str(&contract_id.to_byte_array())));

    open_refused_channel(node1_addr, node2_addr, &asset_id).await;

    // node2 refused the channel because of the reject list, not for another reason (e.g. failing
    // to read the list)
    assert!(ldk_log_lines(&test_dir_node2)
        .iter()
        .any(|l| l.contains("RGB funding rejected by the contract's reject list")));
}

/// The acceptor can't accept a funding without reading the reject list, but the details of why it
/// couldn't read it must not reach the initiator: the reject list URL is committed in the contract
/// genesis, so the initiator chooses it, and the details of the failed request would let it probe
/// the network of the acceptor (e.g. which hosts are reachable and what they answer).
#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn funding_reject_list_unavailable() {
    initialize();

    let test_dir_node1 = format!("{TEST_DIR_BASE}unavailable/node1");
    let test_dir_node2 = format!("{TEST_DIR_BASE}unavailable/node2");
    let (node1_addr, _) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;
    let (node2_addr, _) = start_node(&test_dir_node2, NODE2_PEER_PORT, false).await;

    fund_and_create_utxos(node1_addr, None).await;
    fund_and_create_utxos(node2_addr, None).await;

    // the first request is the initiator checking the inputs of the funding transfer, which is
    // served an empty list, the acceptor's one gets an error status, standing for what a service
    // of the acceptor's network would answer
    let requests = Arc::new(AtomicUsize::new(0));
    let router = axum::Router::new().route(
        "/reject_list",
        axum::routing::get(move || {
            let requests = requests.clone();
            async move {
                if requests.fetch_add(1, Ordering::SeqCst) == 0 {
                    (StatusCode::OK, String::new())
                } else {
                    (StatusCode::IM_A_TEAPOT, String::new())
                }
            }
        }),
    );
    let list_addr = serve_on_own_thread(router);

    let asset_id = issue_asset_ifa_with_reject_list(node1_addr, list_addr).await;

    open_refused_channel(node1_addr, node2_addr, &asset_id).await;

    // node2 refused the channel because it couldn't read the reject list, keeping the details
    let node2_log = ldk_log_lines(&test_dir_node2);
    assert!(node2_log
        .iter()
        .any(|l| l.contains("Failed to read the RGB reject list")));
    assert!(node2_log.iter().any(|l| l.contains("HTTP 418")));

    // node1 was told why, but not the details
    let errors_from_node2: Vec<String> = ldk_log_lines(&test_dir_node1)
        .into_iter()
        .filter(|l| l.contains("Got Err message from"))
        .collect();
    assert!(errors_from_node2
        .iter()
        .any(|l| l.contains("Failed to read the RGB reject list")));
    assert!(
        !errors_from_node2.iter().any(|l| l.contains("HTTP 418")),
        "the details reached the initiator: {errors_from_node2:?}"
    );
}
