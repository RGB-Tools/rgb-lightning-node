use rgb_lib::ContractId;

use crate::routes::{TransferKind, TransferStatus};

use super::*;

const TEST_DIR_BASE: &str = "tmp/link/";

#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn success() {
    initialize();

    let test_dir_base = format!("{TEST_DIR_BASE}success/");
    let test_dir_node1 = format!("{test_dir_base}node1");
    let (node1_addr, _) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;

    fund_and_create_utxos(node1_addr, None).await;

    // the old asset is issued with its link right, the new one points back to it
    let old_asset_id = issue_asset_ifa_with(node1_addr, true, None).await.asset_id;
    let new_asset_id = issue_asset_ifa_with(node1_addr, false, Some(old_asset_id.clone()))
        .await
        .asset_id;
    let old_metadata = asset_metadata(node1_addr, &old_asset_id).await;
    assert!(old_metadata.linked_from_contract.is_none());
    assert!(old_metadata.linked_to_contract.is_none());
    let new_metadata = asset_metadata(node1_addr, &new_asset_id).await;
    assert_eq!(
        new_metadata.linked_from_contract,
        Some(old_asset_id.clone())
    );
    assert!(new_metadata.linked_to_contract.is_none());

    link(node1_addr, &old_asset_id, &new_asset_id).await;
    mine(false);
    refresh_transfers(node1_addr).await;

    let old_metadata = asset_metadata(node1_addr, &old_asset_id).await;
    assert_eq!(old_metadata.linked_to_contract, Some(new_asset_id.clone()));
    let transfers = list_transfers(node1_addr, &old_asset_id).await;
    let link_transfer = transfers
        .iter()
        .find(|t| t.kind == TransferKind::Link)
        .unwrap();
    assert_eq!(link_transfer.status, TransferStatus::Settled);
    assert!(link_transfer.txid.is_some());
    // linking spends the link right only, the asset balance is untouched
    assert_eq!(
        asset_balance_spendable(node1_addr, &old_asset_id).await,
        ISSUE_AMT
    );

    // the link right has been spent, so the asset can't be linked again
    let res = link_res(node1_addr, &old_asset_id, &new_asset_id).await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::FORBIDDEN,
        "Not enough assets",
        "InsufficientAssets",
    )
    .await;
}

#[serial_test::serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[traced_test]
async fn fail() {
    initialize();

    let test_dir_base = format!("{TEST_DIR_BASE}fail/");
    let test_dir_node1 = format!("{test_dir_base}node1");
    let (node1_addr, _) = start_node(&test_dir_node1, NODE1_PEER_PORT, false).await;

    fund_and_create_utxos(node1_addr, None).await;

    let asset_id = issue_asset_ifa_with(node1_addr, true, None).await.asset_id;
    let no_link_right_asset_id = issue_asset_ifa(node1_addr).await.asset_id;
    let nia_asset_id = issue_asset_nia(node1_addr).await.asset_id;

    // invalid contract ID to link from at issuance
    let res = issue_asset_ifa_res(node1_addr, false, Some(s!("invalid"))).await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::BAD_REQUEST,
        "Invalid asset ID: invalid",
        "InvalidAssetID",
    )
    .await;

    // invalid contract ID to link to
    let res = link_res(node1_addr, &asset_id, "invalid").await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::BAD_REQUEST,
        "Invalid asset ID: invalid",
        "InvalidAssetID",
    )
    .await;

    // linking an asset to itself
    let res = link_res(node1_addr, &asset_id, &asset_id).await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::BAD_REQUEST,
        "An asset cannot be linked to itself",
        "CannotLinkToItself",
    )
    .await;

    // schema without link support
    let res = link_res(node1_addr, &nia_asset_id, &asset_id).await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::FORBIDDEN,
        "Link is not supported by schema",
        "UnsupportedLink",
    )
    .await;

    // contract to link to not known to the node
    let unknown_contract_id = ContractId::copy_from_slice([1; 32]).unwrap().to_string();
    let res = link_res(node1_addr, &asset_id, &unknown_contract_id).await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::FORBIDDEN,
        &format!("Contract {unknown_contract_id} is not known to the node"),
        "UnknownLinkedContract",
    )
    .await;

    // contract to link to not issued linked from the linking one
    let res = link_res(node1_addr, &no_link_right_asset_id, &asset_id).await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::FORBIDDEN,
        &format!("Contract {asset_id} cannot be linked"),
        "InvalidLinkedContract",
    )
    .await;

    // contract issued without its link right, linking to one issued linked from it (rgb-lib checks
    // the contract to link to before the link right)
    let linked_from_no_link_right_asset_id =
        issue_asset_ifa_with(node1_addr, false, Some(no_link_right_asset_id.clone()))
            .await
            .asset_id;
    let res = link_res(
        node1_addr,
        &no_link_right_asset_id,
        &linked_from_no_link_right_asset_id,
    )
    .await;
    check_response_is_nok(
        res,
        reqwest::StatusCode::FORBIDDEN,
        "Not enough assets",
        "InsufficientAssets",
    )
    .await;
}
