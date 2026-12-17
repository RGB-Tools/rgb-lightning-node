use amplify::s;
use biscuit_auth::{builder::date, macros::*, PrivateKey};
#[cfg(all(feature = "transaction-sync", feature = "electrum"))]
use bitcoin::block::Header;
#[cfg(all(feature = "transaction-sync", feature = "electrum"))]
use bitcoin::consensus::encode;
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Amount, Denomination};
#[cfg(all(feature = "transaction-sync", feature = "electrum"))]
use bitcoin::{BlockHash, ScriptBuf, Transaction as BitcoinTransaction, Txid};
use chrono::{DateTime, Local, Utc};
use electrum_client::ElectrumApi;
use http::response::Builder;
use lazy_static::lazy_static;
#[cfg(all(feature = "transaction-sync", feature = "electrum"))]
use lightning::chain::transaction::TransactionData;
#[cfg(all(feature = "transaction-sync", feature = "electrum"))]
use lightning::chain::{Confirm, Filter};
use lightning::ln::channelmanager::DROP_FUNDING_SIGNED_ON_NODE;
use lightning::rgb_utils::{RgbInfo, SKIP_COMMITMENT_COLORING_FOR_DIR};
use lightning_invoice::Bolt11Invoice;
#[cfg(all(feature = "transaction-sync", feature = "electrum"))]
use lightning_transaction_sync::ElectrumSyncClient;
use once_cell::sync::Lazy;
use reqwest::Response;
use rgb_lib::wallet::Invoice;
use rgb_lib::BitcoinNetwork;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Mutex, Once, RwLock,
};
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tracing_test::traced_test;

#[cfg(all(feature = "transaction-sync", feature = "electrum"))]
use crate::disk::FilesystemLogger;
use crate::disk::LDK_LOGS_FILE;
use crate::error::APIErrorResponse;
use crate::ldk::{
    DEFER_PAYMENT_CLAIMABLE_ON_NODE, DIVERT_COLORED_FUNDING_ASSETS_ON_NODE, FEE_RATE,
    FORCE_FUNDING_INFLATION_RIGHT_ON_NODE, FORCE_PUSH_ASSET_AMOUNT_ON_NODE,
    HELD_PAYMENT_CLAIMABLE_COUNT, HOLD_PAYMENT_CLAIMABLE_ON_NODE, IGNORE_INBOUND_CHANNELS_ON_NODE,
    INJECT_FAKE_CONSIGNMENT_ON_VANILLA_OPEN_ON_NODE, LEAVE_COLORED_OPEN_UNFUNDED_ON_NODE,
    PAYMENT_CLAIMABLE_DEFERRED, WITHHOLD_FUNDING_MEDIA_ON_NODE,
};
use crate::routes::{
    AddressResponse, AssetBalanceRequest, AssetBalanceResponse, AssetCFA, AssetFilter, AssetIFA,
    AssetMetadataRequest, AssetMetadataResponse, AssetNIA, AssetUDA, Assignment, BackupRequest,
    BitcoindAuth, BtcBalanceRequest, BtcBalanceResponse, ChangePasswordRequest, Channel,
    CloseChannelRequest, ConnectPeerRequest, CreateUtxosRequest, DecodeLNInvoiceRequest,
    DecodeLNInvoiceResponse, DecodeRGBInvoiceRequest, DecodeRGBInvoiceResponse,
    DecodeSwapstringRequest, DecodeSwapstringResponse, DisconnectPeerRequest, EmptyResponse,
    EvmChain, FailTransfersRequest, FailTransfersResponse, GetAssetMediaRequest,
    GetAssetMediaResponse, GetChannelIdRequest, GetChannelIdResponse, GetConsignmentRequest,
    GetConsignmentResponse, GetPaymentRequest, GetPaymentResponse, GetSwapRequest, GetSwapResponse,
    HTLCStatus, InflateRequest, InflateResponse, InitRequest, InitResponse, InvoiceStatus,
    InvoiceStatusRequest, InvoiceStatusResponse, IssueAssetCFARequest, IssueAssetCFAResponse,
    IssueAssetIFARequest, IssueAssetIFAResponse, IssueAssetNIARequest, IssueAssetNIAResponse,
    IssueAssetUDARequest, IssueAssetUDAResponse, KeysendRequest, KeysendResponse, LNInvoiceRequest,
    LNInvoiceResponse, LdkChainSync, LinkRequest, LinkResponse, ListAssetsRequest,
    ListAssetsResponse, ListChannelsResponse, ListPaymentsResponse, ListPeersResponse,
    ListSwapsResponse, ListTransactionsRequest, ListTransactionsResponse, ListTransfersRequest,
    ListTransfersResponse, ListUnspentsRequest, ListUnspentsResponse, MakerExecuteRequest,
    MakerInitRequest, MakerInitResponse, NetworkInfoResponse, NodeInfoResponse, OpenChannelRequest,
    OpenChannelResponse, Payment, Peer, PostAssetMediaResponse, ProvideOutOfBandAckRequest,
    ProvideOutOfBandAckResponse, ProvideOutOfBandConsignmentResponse, Recipient, RefreshRequest,
    RefreshResponse, RestoreRequest, RevokeTokenRequest, RgbInvoiceRequest, RgbInvoiceResponse,
    SendBtcRequest, SendBtcResponse, SendPaymentRequest, SendPaymentResponse, SendRgbRequest,
    SendRgbResponse, Swap, SwapStatus, TakerRequest, Transaction, Transfer, TransferStatus,
    UnlockRequest, Unspent, WitnessData,
};
#[cfg(feature = "bitcoind")]
use crate::routes::{CheckIndexerUrlRequest, CheckIndexerUrlResponse, IndexerProtocol};
use crate::utils::{hex_str, hex_str_to_vec, ELECTRUM_URL_REGTEST, LDK_DIR, PROXY_ENDPOINT_LOCAL};

use super::*;

// only the transaction-sync tests point a node at esplora
#[cfg(all(feature = "esplora", feature = "transaction-sync"))]
const ESPLORA_URL_REGTEST: &str = "http://127.0.0.1:3002";
#[cfg(feature = "bitcoind")]
const BITCOIND_URL_REGTEST: &str = "http://127.0.0.1:18443";
const NODE1_PEER_PORT: u16 = 9801;
const NODE2_PEER_PORT: u16 = 9802;
const NODE3_PEER_PORT: u16 = 9803;
const NODE4_PEER_PORT: u16 = 9804;
const NODE5_PEER_PORT: u16 = 9805;
const NODE6_PEER_PORT: u16 = 9806;

const ISSUE_AMT: u64 = 1000;

const DURATION_SECONDS: u64 = 999;

static INIT: Once = Once::new();

static MINER: Lazy<RwLock<Miner>> = Lazy::new(|| RwLock::new(Miner { no_mine_count: 0 }));

#[cfg(test)]
impl Default for UserArgs {
    fn default() -> Self {
        Self {
            network: BitcoinNetwork::Regtest,
            storage_dir_path: PathBuf::from("tmp/test_name/nodeN"),
            daemon_listening_port: 3001,
            ldk_peer_listening_port: 9735,
            max_media_upload_size_mb: 3,
            max_aggregated_media_size_per_channel_mb: 24,
            max_pending_consignments: 10,
            max_media_files_per_channel: 42,
            root_public_key: None,
        }
    }
}

struct ElectrsRestartGuard;

impl ElectrsRestartGuard {
    fn stop_electrs(&self) {
        let status = Command::new("docker")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .arg("compose")
            .arg("stop")
            .arg("electrs")
            .status()
            .expect("failed to stop electrs");
        assert!(status.success(), "failed to stop electrs");
    }
}

impl Drop for ElectrsRestartGuard {
    fn drop(&mut self) {
        let status = Command::new("docker")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .arg("compose")
            .arg("start")
            .arg("electrs")
            .status()
            .expect("failed to start electrs");
        assert!(status.success(), "failed to start electrs");
        wait_electrs_sync();
    }
}

// Makes `mine` also wait for esplora to catch up with bitcoind, for the duration of a test that
// syncs a node through it. Scoped to a guard so the rest of the suite, which only queries electrs,
// doesn't pay for an indexer it never reads, and so a panicking test cannot leak the setting.
#[cfg(all(feature = "esplora", feature = "transaction-sync"))]
static WAIT_ESPLORA_SYNC: AtomicBool = AtomicBool::new(false);

#[cfg(all(feature = "esplora", feature = "transaction-sync"))]
struct EsploraSyncGuard;

#[cfg(all(feature = "esplora", feature = "transaction-sync"))]
impl EsploraSyncGuard {
    fn set() -> Self {
        WAIT_ESPLORA_SYNC.store(true, Ordering::SeqCst);
        Self
    }
}

#[cfg(all(feature = "esplora", feature = "transaction-sync"))]
impl Drop for EsploraSyncGuard {
    fn drop(&mut self) {
        WAIT_ESPLORA_SYNC.store(false, Ordering::SeqCst);
    }
}

// Sets a test-override static to a node's pubkey and clears it on drop, so a
// panicking test cannot leak the override into the next one
struct NodeOverrideGuard(&'static Mutex<Option<PublicKey>>);

impl NodeOverrideGuard {
    fn set(target: &'static Mutex<Option<PublicKey>>, node_pubkey: &str) -> Self {
        *target.lock().unwrap() = Some(PublicKey::from_str(node_pubkey).unwrap());
        Self(target)
    }
}

impl Drop for NodeOverrideGuard {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

// Makes the payee defer claiming incoming payments, so the payer's HTLC (and any swap it is part
// of) stays pending until the returned guard is dropped.
//
// Must be set before the payment is sent; call `wait_for_deferred_payment` afterwards to know the
// HTLC has actually reached the payee.
fn defer_payment_claimable(payee_pubkey: &str) -> NodeOverrideGuard {
    PAYMENT_CLAIMABLE_DEFERRED.store(false, Ordering::SeqCst);
    NodeOverrideGuard::set(&DEFER_PAYMENT_CLAIMABLE_ON_NODE, payee_pubkey)
}

// Waits for a payment deferred via `defer_payment_claimable` to have reached the payee.
//
// Note that only one payment at a time can be deferred on a node, as a node handles its events
// sequentially. What the gate guarantees is that no payment to that node settles while it is held,
// not that every in-flight payment has reached it.
async fn wait_for_deferred_payment() {
    let t_0 = OffsetDateTime::now_utc();
    while !PAYMENT_CLAIMABLE_DEFERRED.load(Ordering::SeqCst) {
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 40.0 {
            panic!("no payment has been deferred");
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

fn bitcoin_cli() -> [String; 7] {
    [
        s!("exec"),
        s!("-T"),
        s!("-u"),
        s!("blits"),
        s!("bitcoind"),
        s!("bitcoin-cli"),
        s!("-regtest"),
    ]
}

// runs a bitcoin-cli command against the regtest bitcoind, returning its trimmed stdout. wallet
// commands need an explicit `-rpcwallet=<name>` as their first argument
fn bitcoind(args: &[&str]) -> String {
    let output = Command::new("docker")
        .stdin(Stdio::null())
        .arg("compose")
        .args(bitcoin_cli())
        .args(args)
        .output()
        .expect("failed to call bitcoin-cli");
    assert!(
        output.status.success(),
        "bitcoin-cli {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("bitcoin-cli output is not valid UTF-8")
        .trim()
        .to_string()
}

fn check_preimage_matches_hash(payment: &Payment, expected_payment_hash: &str) {
    let payment_preimage = payment.preimage.as_ref().unwrap();
    let payment_preimage_hash =
        hex_str(&Sha256::hash(&hex_str_to_vec(payment_preimage).unwrap()).to_byte_array());
    assert_eq!(payment_preimage_hash, expected_payment_hash);
}

async fn check_response_is_ok(res: Response) -> Response {
    if res.status() != reqwest::StatusCode::OK {
        panic!("reqwest response is not OK: {:?}", res.text().await);
    }
    res
}

async fn check_response_is_nok(
    res: Response,
    expected_status: reqwest::StatusCode,
    expected_message: &str,
    expected_name: &str,
) {
    assert_eq!(res.status(), expected_status);
    let api_error_response = res.json::<APIErrorResponse>().await.unwrap();
    assert_eq!(api_error_response.code, expected_status.as_u16());
    assert!(api_error_response.error.contains(expected_message));
    assert_eq!(api_error_response.name, expected_name);
}

fn fund_wallet(address: String, sats: u64) {
    let amt = Amount::from_sat(sats);
    let btc_str = amt.to_string_in(Denomination::Bitcoin);
    bitcoind(&["-rpcwallet=miner", "sendtoaddress", &address, &btc_str]);
}

fn get_txout(txid: &str) -> String {
    bitcoind(&["-rpcwallet=miner", "gettxout", txid, "0"])
}

async fn start_daemon(
    node_test_dir: &str,
    node_peer_port: u16,
    root_public_key: Option<biscuit_auth::PublicKey>,
    keep_node_dir: bool,
) -> SocketAddr {
    if !keep_node_dir && Path::new(&node_test_dir).is_dir() {
        std::fs::remove_dir_all(node_test_dir).unwrap();
    }
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let node_address = listener.local_addr().unwrap();
    std::fs::create_dir_all(node_test_dir).unwrap();
    let args = UserArgs {
        storage_dir_path: node_test_dir.into(),
        ldk_peer_listening_port: node_peer_port,
        root_public_key,
        ..Default::default()
    };
    tokio::spawn(async move {
        let (router, app_state) = app(args).await.unwrap();
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal(app_state))
            .await
            .unwrap();
    });
    node_address
}

async fn init(node_address: SocketAddr, password: &str, mnemonic: Option<String>) -> InitResponse {
    let res = init_res(node_address, password, mnemonic).await;
    check_response_is_ok(res)
        .await
        .json::<InitResponse>()
        .await
        .unwrap()
}

async fn init_res(node_address: SocketAddr, password: &str, mnemonic: Option<String>) -> Response {
    let payload = InitRequest {
        password: password.to_string(),
        mnemonic,
    };
    reqwest::Client::new()
        .post(format!("http://{node_address}/init"))
        .json(&payload)
        .send()
        .await
        .unwrap()
}

async fn init_with_bearer(
    node_address: SocketAddr,
    password: &str,
    mnemonic: Option<String>,
    token: &str,
) -> InitResponse {
    let payload = InitRequest {
        password: password.to_string(),
        mnemonic,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/init"))
        .json(&payload)
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<InitResponse>()
        .await
        .unwrap()
}

async fn start_node(
    node_test_dir: &str,
    node_peer_port: u16,
    keep_node_dir: bool,
) -> (SocketAddr, String) {
    start_node_with(
        node_test_dir,
        node_peer_port,
        keep_node_dir,
        default_ldk_chain_sync(),
        ELECTRUM_URL_REGTEST.to_string(),
        None,
    )
    .await
}

async fn start_node_with(
    node_test_dir: &str,
    node_peer_port: u16,
    keep_node_dir: bool,
    ldk_chain_sync: LdkChainSync,
    indexer_url: String,
    bitcoind_auth: Option<BitcoindAuth>,
) -> (SocketAddr, String) {
    println!("starting node with peer port {node_peer_port}");
    let node_address = start_daemon(node_test_dir, node_peer_port, None, keep_node_dir).await;

    let password = format!("{node_test_dir}.{node_peer_port}");

    if !keep_node_dir {
        init(node_address, &password, None).await;
    }

    unlock_with(
        node_address,
        &password,
        ldk_chain_sync,
        indexer_url,
        bitcoind_auth,
    )
    .await;

    println!("node on peer port {node_peer_port} started with address {node_address:?}");
    (node_address, password)
}

#[cfg(feature = "bitcoind")]
// start a node whose RGB wallet uses the regtest bitcoind as indexer
async fn start_node_bitcoind(node_test_dir: &str, node_peer_port: u16) -> SocketAddr {
    start_node_with(
        node_test_dir,
        node_peer_port,
        false,
        default_ldk_chain_sync(),
        BITCOIND_URL_REGTEST.to_string(),
        Some(bitcoind_auth_regtest()),
    )
    .await
    .0
}

async fn address(node_address: SocketAddr) -> String {
    println!("getting address for node {node_address}");
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/address"))
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<AddressResponse>()
        .await
        .unwrap()
        .address
}

async fn asset_balance(node_address: SocketAddr, asset_id: &str) -> AssetBalanceResponse {
    println!("getting balance for asset {asset_id} on node {node_address}");
    let payload = AssetBalanceRequest {
        asset_id: asset_id.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/assetbalance"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<AssetBalanceResponse>()
        .await
        .unwrap()
}

async fn asset_balance_offchain_outbound(node_address: SocketAddr, asset_id: &str) -> u64 {
    asset_balance(node_address, asset_id)
        .await
        .offchain_outbound
}

async fn asset_balance_spendable(node_address: SocketAddr, asset_id: &str) -> u64 {
    asset_balance(node_address, asset_id).await.spendable
}

async fn asset_metadata(node_address: SocketAddr, asset_id: &str) -> AssetMetadataResponse {
    println!("getting metadata for asset {asset_id} on node {node_address}");
    let payload = AssetMetadataRequest {
        asset_id: asset_id.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/assetmetadata"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<AssetMetadataResponse>()
        .await
        .unwrap()
}

async fn backup(node_address: SocketAddr, backup_path: &str, password: &str) {
    println!("performing backup for node {node_address} on {backup_path}");
    let payload = BackupRequest {
        backup_path: backup_path.to_string(),
        password: password.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/backup"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap();
}

#[cfg(feature = "bitcoind")]
fn bitcoind_auth_regtest() -> BitcoindAuth {
    BitcoindAuth::UserPass {
        username: s!("user"),
        password: s!("password"),
    }
}

async fn btc_balance(node_address: SocketAddr) -> BtcBalanceResponse {
    println!("getting BTC balance for node {node_address}");
    let payload = BtcBalanceRequest { skip_sync: false };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/btcbalance"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<BtcBalanceResponse>()
        .await
        .unwrap()
}

async fn change_password(node_address: SocketAddr, old_password: &str, new_password: &str) {
    println!("changing password for node {node_address}");
    let payload = ChangePasswordRequest {
        old_password: old_password.to_string(),
        new_password: new_password.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/changepassword"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap();
}

#[cfg(feature = "bitcoind")]
async fn check_indexer_url_res(
    node_address: SocketAddr,
    indexer_url: &str,
    bitcoind_auth: Option<BitcoindAuth>,
) -> Response {
    let payload = CheckIndexerUrlRequest {
        indexer_url: indexer_url.to_string(),
        bitcoind_auth,
    };
    reqwest::Client::new()
        .post(format!("http://{node_address}/checkindexerurl"))
        .json(&payload)
        .send()
        .await
        .unwrap()
}

async fn check_payment_status(
    node_address: SocketAddr,
    payment_hash: &str,
    expected_status: HTLCStatus,
) -> Option<Payment> {
    println!("checking payment {payment_hash} is {expected_status:?} on node {node_address}");
    let payments = list_payments(node_address).await;
    if let Some(payment) = payments.iter().find(|p| p.payment_hash == payment_hash) {
        if payment.status == expected_status {
            return Some(payment.clone());
        }
        println!("payment found but with status: {:?}", payment.status);
    }
    None
}

async fn close_channel(node_address: SocketAddr, channel_id: &str, peer_pubkey: &str, force: bool) {
    println!(
        "{}closing channel {channel_id} from node {node_address}",
        if force { "force-" } else { "cooperatively " }
    );
    stop_mining();
    let payload = CloseChannelRequest {
        channel_id: channel_id.to_string(),
        peer_pubkey: peer_pubkey.to_string(),
        force,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/closechannel"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap();

    let t_0 = OffsetDateTime::now_utc();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let channels = list_channels(node_address).await;
        if !channels.iter().any(|c| c.channel_id == channel_id) {
            let block_num = match force {
                true => 144,
                false => 6,
            };
            mine_n_blocks(true, block_num);
            break;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 30.0 {
            panic!("channel is taking too long to close")
        }
    }
}

// Waits until the channel's funding output is spent by a confirmed tx
// (commitment or cooperative close) and returns the spending txid
async fn wait_for_funding_spend_txid(node_test_dir: &str, channel_id: &str) -> String {
    let needle = format!("Channel {channel_id} closed by funding output spend in txid ");
    let t_0 = OffsetDateTime::now_utc();
    loop {
        let txid = ldk_log_lines(node_test_dir)
            .iter()
            .find_map(|l| l.split_once(&needle).map(|(_, rest)| rest.to_string()));
        // defensive: a partially-flushed line would be shorter than a txid; retry rather than panic
        if let Some(txid) = txid {
            if txid.len() >= 64 {
                return txid[..64].to_string();
            }
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 30.0 {
            panic!("confirmed commitment for channel {channel_id} not seen in logs");
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

async fn connect_peer(node_address: SocketAddr, peer_pubkey: &str, peer_addr: &str) {
    println!("connecting peer {peer_pubkey} from node {node_address}");
    let payload = ConnectPeerRequest {
        peer_pubkey_and_addr: format!("{peer_pubkey}@{peer_addr}"),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/connectpeer"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap();
}

async fn create_utxos(node_address: SocketAddr, up_to: bool, num: Option<u8>, size: Option<u32>) {
    println!(
        "creating{}{} UTXOs{} for node {node_address}",
        if up_to { " up to" } else { "" },
        if let Some(num) = num {
            format!(" {}", num)
        } else {
            s!("")
        },
        if let Some(size) = size {
            format!(" of size {}", size)
        } else {
            s!("")
        },
    );

    let num = if num.is_some() { num } else { Some(10) };
    let payload = CreateUtxosRequest {
        up_to,
        num,
        size,
        fee_rate: FEE_RATE,
        skip_sync: false,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/createutxos"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap();
}

async fn decode_ln_invoice(node_address: SocketAddr, invoice: &str) -> DecodeLNInvoiceResponse {
    println!("decoding LN invoice {invoice} for node {node_address}");
    let payload = DecodeLNInvoiceRequest {
        invoice: invoice.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/decodelninvoice"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<DecodeLNInvoiceResponse>()
        .await
        .unwrap()
}

async fn decode_rgb_invoice(node_address: SocketAddr, invoice: &str) -> DecodeRGBInvoiceResponse {
    println!("decoding RGB invoice {invoice} for node {node_address}");
    let payload = DecodeRGBInvoiceRequest {
        invoice: invoice.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/decodergbinvoice"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<DecodeRGBInvoiceResponse>()
        .await
        .unwrap()
}

async fn decode_swapstring(node_address: SocketAddr, swapstring: &str) -> DecodeSwapstringResponse {
    println!("decoding swapstring {swapstring} for node {node_address}");
    let payload = DecodeSwapstringRequest {
        swapstring: swapstring.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/decodeswapstring"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<DecodeSwapstringResponse>()
        .await
        .unwrap()
}

async fn disconnect_peer(node_address: SocketAddr, peer_pubkey: &str) {
    println!("disconnecting peer {peer_pubkey} from node {node_address}");
    let payload = DisconnectPeerRequest {
        peer_pubkey: peer_pubkey.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/disconnectpeer"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap();
}

async fn fail_transfers(node_address: SocketAddr, batch_transfer_idx: Option<i32>) -> bool {
    println!(
        "failing transfers, batch_transfer_idx {batch_transfer_idx:?} from node {node_address}"
    );
    let payload = FailTransfersRequest {
        batch_transfer_idx,
        no_asset_only: false,
        skip_sync: false,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/failtransfers"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<FailTransfersResponse>()
        .await
        .unwrap()
        .transfers_changed
}

async fn fund_with_and_create_utxos(node_address: SocketAddr, num: Option<u8>, sats: u64) {
    println!("funding wallet for node {node_address}");
    let addr = address(node_address).await;

    fund_wallet(addr, sats);
    mine(false);

    create_utxos(node_address, false, Some(num.unwrap_or(10)), None).await;
    mine(false);
}

async fn fund_and_create_utxos(node_address: SocketAddr, num: Option<u8>) {
    fund_with_and_create_utxos(node_address, num, 100_000_000).await;
}

async fn get_asset_media(node_address: SocketAddr, digest: &str) -> String {
    println!("requesting media for digest {digest} from node {node_address}");
    let payload = GetAssetMediaRequest {
        digest: digest.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/getassetmedia"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<GetAssetMediaResponse>()
        .await
        .unwrap()
        .bytes_hex
}

async fn get_consignment(node_address: SocketAddr, asset_id: &str, txid: &str) -> String {
    println!("requesting consignment for asset {asset_id} txid {txid} from node {node_address}");
    let payload = GetConsignmentRequest {
        asset_id: asset_id.to_string(),
        txid: txid.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/getconsignment"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<GetConsignmentResponse>()
        .await
        .unwrap()
        .bytes_hex
}

async fn get_channel_id(node_address: SocketAddr, temp_chan_id: &str) -> String {
    println!("requesting channel ID for temporary ID {temp_chan_id} from node {node_address}");
    let payload = GetChannelIdRequest {
        temporary_channel_id: temp_chan_id.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/getchannelid"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<GetChannelIdResponse>()
        .await
        .unwrap()
        .channel_id
}

async fn inflate(node_address: SocketAddr, asset_id: &str, inflation_amount: u64) {
    println!("inflating asset {asset_id} by {inflation_amount}");
    let payload = InflateRequest {
        asset_id: asset_id.to_string(),
        inflation_amounts: vec![inflation_amount],
        fee_rate: FEE_RATE,
        min_confirmations: 1,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/inflate"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<InflateResponse>()
        .await
        .unwrap();
}

async fn invoice_status(node_address: SocketAddr, invoice: &str) -> InvoiceStatus {
    println!("getting status of invoice {invoice} for node {node_address}");
    let payload = InvoiceStatusRequest {
        invoice: invoice.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/invoicestatus"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<InvoiceStatusResponse>()
        .await
        .unwrap()
        .status
}

async fn issue_asset_cfa(node_address: SocketAddr, file_path: Option<&str>) -> AssetCFA {
    println!("issuing CFA asset on node {node_address}");
    let mut file_digest = None;
    if let Some(fp) = file_path {
        file_digest = Some(post_asset_media(node_address, fp).await);
    }
    let payload = IssueAssetCFARequest {
        amounts: vec![2000],
        name: s!("Collectible"),
        details: None,
        precision: 0,
        file_digest,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/issueassetcfa"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<IssueAssetCFAResponse>()
        .await
        .unwrap()
        .asset
}

async fn issue_asset_ifa(node_address: SocketAddr) -> AssetIFA {
    issue_asset_ifa_with(node_address, false, None).await
}

async fn issue_asset_ifa_with(
    node_address: SocketAddr,
    link_right: bool,
    linked_from_contract: Option<String>,
) -> AssetIFA {
    let res = issue_asset_ifa_res(node_address, link_right, linked_from_contract).await;
    check_response_is_ok(res)
        .await
        .json::<IssueAssetIFAResponse>()
        .await
        .unwrap()
        .asset
}

async fn issue_asset_ifa_with_reject_list(
    node_address: SocketAddr,
    list_addr: SocketAddr,
) -> String {
    let payload = IssueAssetIFARequest {
        amounts: vec![ISSUE_AMT],
        inflation_amounts: vec![2000],
        ticker: Some(s!("USDT")),
        name: s!("Tether"),
        precision: 0,
        reject_list_url: Some(format!("http://{list_addr}/reject_list")),
        link_right: false,
        linked_from_contract: None,
        skip_contract_checks: false,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/issueassetifa"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<IssueAssetIFAResponse>()
        .await
        .unwrap()
        .asset
        .asset_id
}

async fn issue_asset_ifa_res(
    node_address: SocketAddr,
    link_right: bool,
    linked_from_contract: Option<String>,
) -> Response {
    println!("issuing IFA asset on node {node_address}");
    let payload = IssueAssetIFARequest {
        amounts: vec![ISSUE_AMT],
        inflation_amounts: vec![2000],
        ticker: Some(s!("USDT")),
        name: s!("Tether"),
        precision: 0,
        reject_list_url: None,
        link_right,
        linked_from_contract,
        skip_contract_checks: false,
    };
    reqwest::Client::new()
        .post(format!("http://{node_address}/issueassetifa"))
        .json(&payload)
        .send()
        .await
        .unwrap()
}

async fn issue_asset_nia(node_address: SocketAddr) -> AssetNIA {
    println!("issuing NIA asset on node {node_address}");
    let payload = IssueAssetNIARequest {
        amounts: vec![ISSUE_AMT],
        ticker: s!("USDT"),
        name: s!("Tether"),
        precision: 0,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/issueassetnia"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<IssueAssetNIAResponse>()
        .await
        .unwrap()
        .asset
}

async fn issue_asset_uda(node_address: SocketAddr, file_path: Option<&str>) -> AssetUDA {
    println!("issuing UDA asset on node {node_address}");
    let mut media_file_digest = None;
    if let Some(fp) = file_path {
        media_file_digest = Some(post_asset_media(node_address, fp).await);
    }
    let payload = IssueAssetUDARequest {
        ticker: s!("UNI"),
        name: s!("Unique"),
        details: None,
        precision: 0,
        media_file_digest,
        attachments_file_digests: vec![],
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/issueassetuda"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<IssueAssetUDAResponse>()
        .await
        .unwrap()
        .asset
}

#[allow(clippy::too_many_arguments)]
async fn with_ln_balance_checks(
    node_address: SocketAddr,
    counterparty_node_address: SocketAddr,
    asset_id: Option<String>,
    asset_amount: Option<u64>,
    initial_ln_balance_rgb: Option<u64>,
    counterparty_initial_ln_balance_rgb: Option<u64>,
    payment_hash: &str,
    defer_guard: NodeOverrideGuard,
) {
    // the payee is deferring the claim, so the payment is provably still pending here: without
    // that gate it could have settled before we get to look at it, making this check racy
    wait_for_deferred_payment().await;
    check_payment_status(node_address, payment_hash, HTLCStatus::Pending)
        .await
        .unwrap();

    // let the payee claim, so the payment can settle
    drop(defer_guard);

    if let Some(asset_id) = &asset_id {
        let final_ln_balance_rgb = initial_ln_balance_rgb.unwrap() - asset_amount.unwrap();
        wait_for_ln_balance(node_address, asset_id, final_ln_balance_rgb).await;
    }
    wait_for_ln_payment(node_address, payment_hash, HTLCStatus::Succeeded).await;
    if let Some(asset_id) = &asset_id {
        let counterparty_final_ln_balance =
            counterparty_initial_ln_balance_rgb.unwrap() + asset_amount.unwrap();
        wait_for_ln_balance(
            counterparty_node_address,
            asset_id,
            counterparty_final_ln_balance,
        )
        .await;
    }
    wait_for_ln_payment(
        counterparty_node_address,
        payment_hash,
        HTLCStatus::Succeeded,
    )
    .await;
}

async fn keysend_raw(
    node_address: SocketAddr,
    dest_pubkey: &str,
    amt_msat: Option<u64>,
    asset_id: Option<&str>,
    asset_amount: Option<u64>,
) -> KeysendResponse {
    println!(
        "sending spontaneously {asset_amount:?} of asset {asset_id:?} from node {node_address} \
         to {dest_pubkey}"
    );
    let amt_msat = amt_msat.unwrap_or(3000000);
    let payload = KeysendRequest {
        dest_pubkey: dest_pubkey.to_string(),
        amt_msat,
        asset_id: asset_id.map(|a| a.to_string()),
        asset_amount,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/keysend"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<KeysendResponse>()
        .await
        .unwrap()
}

async fn keysend(
    node_address: SocketAddr,
    dest_pubkey: &str,
    amt_msat: Option<u64>,
    asset_id: Option<&str>,
    asset_amount: Option<u64>,
) -> Payment {
    let keysend = keysend_raw(node_address, dest_pubkey, amt_msat, asset_id, asset_amount).await;
    wait_for_ln_payment(node_address, &keysend.payment_hash, HTLCStatus::Succeeded).await
}

#[allow(clippy::too_many_arguments)]
async fn keysend_with_ln_balance(
    node_address: SocketAddr,
    counterparty_node_address: SocketAddr,
    dest_pubkey: &str,
    amt_msat: Option<u64>,
    asset_id: Option<&str>,
    asset_amount: Option<u64>,
    initial_ln_balance_rgb: Option<u64>,
    counterparty_initial_ln_balance_rgb: Option<u64>,
) {
    let defer_guard = defer_payment_claimable(dest_pubkey);
    let res = keysend_raw(node_address, dest_pubkey, amt_msat, asset_id, asset_amount).await;

    with_ln_balance_checks(
        node_address,
        counterparty_node_address,
        asset_id.map(|a| a.to_string()),
        asset_amount,
        initial_ln_balance_rgb,
        counterparty_initial_ln_balance_rgb,
        &res.payment_hash,
        defer_guard,
    )
    .await;
}

// Lines of a node's LDK log file (empty if the log doesn't exist yet)
fn ldk_log_lines(node_test_dir: &str) -> Vec<String> {
    let log_path = PathBuf::from(node_test_dir)
        .join(LDK_DIR)
        .join(LOGS_DIR)
        .join(LDK_LOGS_FILE);
    let Ok(file) = File::open(log_path) else {
        return vec![];
    };
    BufReader::new(file).lines().map_while(Result::ok).collect()
}

/// Serve the router, returning its address.
///
/// The server gets its own thread and runtime: a node blocks a worker of the runtime it runs on
/// while it makes some requests (e.g. the acceptor of a channel reading the reject list), which in
/// tests is the single-worker one of the test, so a server spawned there would be starved and the
/// node's request would fail instead.
fn serve_on_own_thread(router: axum::Router) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(listener, router).await.unwrap()
            })
    });
    addr
}

/// Serve a fake EVM JSON-RPC endpoint for the chain with the given ID, answering what going online
/// checks (the chain ID and the state as of the latest finalized block) while `up` is set and
/// failing every request otherwise, returning its URL and the number of requests it received.
fn serve_evm_rpc(chain_id: u64, up: Arc<AtomicBool>) -> (String, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let requests_served = requests.clone();
    let router = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(req): axum::Json<serde_json::Value>| {
            let up = up.clone();
            requests_served.fetch_add(1, Ordering::SeqCst);
            async move {
                if !up.load(Ordering::SeqCst) {
                    return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
                }
                let result = match req["method"].as_str() {
                    Some("eth_chainId") => serde_json::json!(format!("{chain_id:#x}")),
                    Some("eth_getBlockByNumber") => serde_json::json!({ "number": "0x10" }),
                    Some("eth_call") => serde_json::json!("0x"),
                    _ => return Err(axum::http::StatusCode::BAD_REQUEST),
                };
                Ok(axum::Json(
                    serde_json::json!({ "jsonrpc": "2.0", "id": req["id"], "result": result }),
                ))
            }
        }),
    );
    (format!("http://{}", serve_on_own_thread(router)), requests)
}

/// Open a channel from node1 to node2 funded with the given asset, which node2 is expected to
/// refuse, waiting for node1 to discard it.
async fn open_refused_channel(node1_addr: SocketAddr, node2_addr: SocketAddr, asset_id: &str) {
    let node2_pubkey = node_info(node2_addr).await.pubkey;
    open_channel_raw(
        node1_addr,
        &node2_pubkey,
        Some(NODE2_PEER_PORT),
        Some(100_000),
        None,
        Some(100),
        Some(asset_id),
        None,
        None,
        None,
        None,
        true,
        true,
    )
    .await
    .unwrap();

    // node2 rejects the funding, so node1's pending channel is discarded
    let t_0 = OffsetDateTime::now_utc();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if list_channels(node1_addr).await.is_empty() {
            break;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 30.0 {
            panic!("initiator channel was not discarded");
        }
    }

    node_info(node2_addr).await;
    assert!(list_channels(node2_addr).await.is_empty());
}

/// The lines of the rgb-lib log of the wallet of the node in the given directory
fn rgb_lib_log_lines(node_test_dir: &str) -> Vec<String> {
    // the wallet directory, named after the wallet fingerprint, is the one holding the log
    let log_path = std::fs::read_dir(node_test_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path().join("log"))
        .find(|log_path| log_path.is_file())
        .unwrap();
    let file = File::open(log_path).unwrap();
    BufReader::new(file).lines().map_while(Result::ok).collect()
}

async fn link(node_address: SocketAddr, asset_id: &str, linked_to_contract: &str) {
    let res = link_res(node_address, asset_id, linked_to_contract).await;
    check_response_is_ok(res)
        .await
        .json::<LinkResponse>()
        .await
        .unwrap();
}

async fn link_res(node_address: SocketAddr, asset_id: &str, linked_to_contract: &str) -> Response {
    println!("linking asset {asset_id} to contract {linked_to_contract}");
    let payload = LinkRequest {
        asset_id: asset_id.to_string(),
        linked_to_contract: linked_to_contract.to_string(),
        fee_rate: FEE_RATE,
        min_confirmations: 1,
        skip_contract_checks: false,
    };
    reqwest::Client::new()
        .post(format!("http://{node_address}/link"))
        .json(&payload)
        .send()
        .await
        .unwrap()
}

async fn list_assets(node_address: SocketAddr) -> ListAssetsResponse {
    println!("listing assets for node {node_address}");
    let payload = ListAssetsRequest {
        filter_asset_schemas: vec![],
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/listassets"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<ListAssetsResponse>()
        .await
        .unwrap()
}

async fn list_channels(node_address: SocketAddr) -> Vec<Channel> {
    println!("listing channels for node {node_address}");
    let res = reqwest::Client::new()
        .get(format!("http://{node_address}/listchannels"))
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<ListChannelsResponse>()
        .await
        .unwrap()
        .channels
}

async fn list_payments(node_address: SocketAddr) -> Vec<Payment> {
    println!("listing payments for node {node_address}");
    let res = reqwest::Client::new()
        .get(format!("http://{node_address}/listpayments"))
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<ListPaymentsResponse>()
        .await
        .unwrap()
        .payments
}
async fn get_payment(node_address: SocketAddr, payment_hash: &str) -> Payment {
    println!("getting payment for node {node_address}");
    let payload = GetPaymentRequest {
        payment_hash: payment_hash.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/getpayment"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<GetPaymentResponse>()
        .await
        .unwrap()
        .payment
}

async fn list_peers(node_address: SocketAddr) -> Vec<Peer> {
    println!("listing peers for node {node_address}");
    let res = reqwest::Client::new()
        .get(format!("http://{node_address}/listpeers"))
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<ListPeersResponse>()
        .await
        .unwrap()
        .peers
}

async fn list_swaps(node_address: SocketAddr) -> ListSwapsResponse {
    println!("listing swaps for node {node_address}");
    let res = reqwest::Client::new()
        .get(format!("http://{node_address}/listswaps"))
        .send()
        .await
        .unwrap();
    check_response_is_ok(res).await.json().await.unwrap()
}

async fn get_swap(node_address: SocketAddr, payment_hash: &str, taker: bool) -> Swap {
    println!("getting swap with payment hash {payment_hash} for node {node_address}");
    let payload = GetSwapRequest {
        payment_hash: payment_hash.to_string(),
        taker,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/getswap"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<GetSwapResponse>()
        .await
        .unwrap()
        .swap
}

async fn list_transactions(node_address: SocketAddr) -> Vec<Transaction> {
    println!("listing transactions for node {node_address}");
    let payload = ListTransactionsRequest { skip_sync: false };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/listtransactions"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<ListTransactionsResponse>()
        .await
        .unwrap()
        .transactions
}

async fn list_transfers(node_address: SocketAddr, asset_id: &str) -> Vec<Transfer> {
    println!("listing transfers for asset {asset_id} on node {node_address}");
    let payload = ListTransfersRequest {
        asset_filter: AssetFilter::Id(asset_id.to_string()),
        txid: None,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/listtransfers"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<ListTransfersResponse>()
        .await
        .unwrap()
        .transfers
}

async fn list_unspents(node_address: SocketAddr) -> Vec<Unspent> {
    println!("listing unspents for node {node_address}");
    let payload = ListUnspentsRequest {
        settled_only: false,
        skip_sync: false,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/listunspents"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<ListUnspentsResponse>()
        .await
        .unwrap()
        .unspents
}

async fn ln_invoice(
    node_address: SocketAddr,
    amt_msat: Option<u64>,
    asset_id: Option<&str>,
    asset_amount: Option<u64>,
    expiry_sec: u32,
) -> LNInvoiceResponse {
    println!(
        "generating invoice for {asset_amount:?} of asset {asset_id:?} for node {node_address}"
    );
    let payload = LNInvoiceRequest {
        amt_msat: Some(amt_msat.unwrap_or(3000000)),
        expiry_sec,
        asset_id: asset_id.map(|a| a.to_string()),
        asset_amount,
        description: None,
        description_hash: None,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/lninvoice"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<LNInvoiceResponse>()
        .await
        .unwrap()
}

async fn lock(node_address: SocketAddr) {
    println!("locking node {node_address}");
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/lock"))
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap();
}

async fn maker_execute(
    node_address: SocketAddr,
    swapstring: String,
    payment_secret: String,
    taker_pubkey: String,
) {
    let res = maker_execute_raw(node_address, swapstring, payment_secret, taker_pubkey).await;
    let _ = check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await;
}

async fn maker_execute_raw(
    node_address: SocketAddr,
    swapstring: String,
    payment_secret: String,
    taker_pubkey: String,
) -> Response {
    println!("executing swap {swapstring} from node {node_address}");
    let payload = MakerExecuteRequest {
        swapstring,
        payment_secret,
        taker_pubkey,
    };
    reqwest::Client::new()
        .post(format!("http://{node_address}/makerexecute"))
        .json(&payload)
        .send()
        .await
        .unwrap()
}

async fn maker_init(
    node_address: SocketAddr,
    qty_from: u64,
    from_asset: Option<&str>,
    qty_to: u64,
    to_asset: Option<&str>,
    timeout_sec: u32,
) -> MakerInitResponse {
    println!(
        "initializing swap from {qty_from} of {from_asset:?} \
        to {qty_to} of {to_asset:?} on node {node_address}"
    );
    let payload = MakerInitRequest {
        qty_from,
        qty_to,
        from_asset: from_asset.map(|a| a.into()),
        to_asset: to_asset.map(|a| a.into()),
        timeout_sec,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/makerinit"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<MakerInitResponse>()
        .await
        .unwrap()
}

async fn network_info(node_address: SocketAddr) -> NetworkInfoResponse {
    println!("getting network info for node {node_address}");
    let res = reqwest::Client::new()
        .get(format!("http://{node_address}/networkinfo"))
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<NetworkInfoResponse>()
        .await
        .unwrap()
}

async fn node_info(node_address: SocketAddr) -> NodeInfoResponse {
    println!("getting node info for {node_address}");
    let res = reqwest::Client::new()
        .get(format!("http://{node_address}/nodeinfo"))
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<NodeInfoResponse>()
        .await
        .unwrap()
}

async fn open_channel(
    node_address: SocketAddr,
    dest_peer_pubkey: &str,
    dest_peer_port: Option<u16>,
    capacity_sat: Option<u64>,
    push_msat: Option<u64>,
    asset_amount: Option<u64>,
    asset_id: Option<&str>,
) -> Channel {
    open_channel_with_custom_data(
        node_address,
        dest_peer_pubkey,
        dest_peer_port,
        capacity_sat,
        push_msat,
        asset_amount,
        asset_id,
        None,
        None,
        None,
        None,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn open_channel_with_retry(
    node_address: SocketAddr,
    dest_peer_pubkey: &str,
    dest_peer_port: Option<u16>,
    capacity_sat: Option<u64>,
    push_msat: Option<u64>,
    asset_amount: Option<u64>,
    asset_id: Option<&str>,
    push_asset_amount: Option<u64>,
    max_retries: u32,
) -> Channel {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let result = open_channel_funded_raw(
            node_address,
            dest_peer_pubkey,
            dest_peer_port,
            capacity_sat,
            push_msat,
            asset_amount,
            asset_id,
            push_asset_amount,
            None,
            None,
            None,
            true,
            true,
        )
        .await;

        match result {
            Ok(channel) => return channel,
            Err(res) if res.status() == reqwest::StatusCode::FORBIDDEN && attempt < max_retries => {
                println!(
                    "Channel opening in progress (attempt {}/{}), retrying in 5s...",
                    attempt, max_retries
                );
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
            Err(res) => {
                panic!(
                    "Failed to open channel after {} attempts with status: {}",
                    attempt,
                    res.status()
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn open_channel_funded_raw(
    node_address: SocketAddr,
    dest_peer_pubkey: &str,
    dest_peer_port: Option<u16>,
    capacity_sat: Option<u64>,
    push_msat: Option<u64>,
    asset_amount: Option<u64>,
    asset_id: Option<&str>,
    push_asset_amount: Option<u64>,
    fee_base_msat: Option<u32>,
    fee_proportional_millionths: Option<u32>,
    temporary_channel_id: Option<&str>,
    with_anchors: bool,
    public: bool,
) -> Result<Channel, Box<Response>> {
    open_channel_raw(
        node_address,
        dest_peer_pubkey,
        dest_peer_port,
        capacity_sat,
        push_msat,
        asset_amount,
        asset_id,
        push_asset_amount,
        fee_base_msat,
        fee_proportional_millionths,
        temporary_channel_id,
        with_anchors,
        public,
    )
    .await?;

    let t_0 = OffsetDateTime::now_utc();
    let mut channel_id = None;
    let mut channel_funded = false;
    while !channel_funded {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let channels = list_channels(node_address).await;
        if let Some(channel) = channels.iter().find(|c| {
            let asset_amounts_match = if asset_id.is_some() {
                let local_amount = asset_amount.unwrap_or(0) - push_asset_amount.unwrap_or(0);
                let remote_amount = push_asset_amount.unwrap_or(0);
                c.asset_local_amount == Some(local_amount)
                    && c.asset_remote_amount == Some(remote_amount)
            } else {
                c.asset_local_amount.is_none() && c.asset_remote_amount.is_none()
            };
            !c.ready
                && c.peer_pubkey == dest_peer_pubkey
                && c.asset_id == asset_id.map(|id| id.to_string())
                && asset_amounts_match
        }) {
            if let Some(txid) = &channel.funding_txid {
                let txout = get_txout(txid);
                if !txout.is_empty() {
                    mine_n_blocks(false, 6);
                    channel_id = Some(channel.channel_id.clone());
                    channel_funded = true;
                    continue;
                }
            }
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 50.0 {
            // channel may have been force-closed before reaching ChannelPending
            // (e.g. InsufficientAssignments in FundingGenerationReady).
            // return an error so the retry logic can try again.
            println!("cannot find funding TX for channel to {dest_peer_pubkey}");
            return Err(Box::new(Response::from(
                Builder::new()
                    .status(reqwest::StatusCode::FORBIDDEN)
                    .body("")
                    .unwrap(),
            )));
        }
    }
    let channel_id = channel_id.unwrap();

    let t_0 = OffsetDateTime::now_utc();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let channels = list_channels(node_address).await;
        let channel = channels
            .iter()
            .find(|c| c.channel_id == channel_id)
            .unwrap();
        if channel.ready {
            return Ok(channel.clone());
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 10.0 {
            panic!("channel is taking too long to be ready")
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn open_channel_raw(
    node_address: SocketAddr,
    dest_peer_pubkey: &str,
    dest_peer_port: Option<u16>,
    capacity_sat: Option<u64>,
    push_msat: Option<u64>,
    asset_amount: Option<u64>,
    asset_id: Option<&str>,
    push_asset_amount: Option<u64>,
    fee_base_msat: Option<u32>,
    fee_proportional_millionths: Option<u32>,
    temporary_channel_id: Option<&str>,
    with_anchors: bool,
    public: bool,
) -> Result<OpenChannelResponse, Box<Response>> {
    println!(
        "opening channel with {asset_amount:?} of asset {asset_id:?} from node {node_address} \
              to {dest_peer_pubkey}"
    );

    wait_for_height(node_address, get_block_count()).await;

    let peer_pubkey_and_opt_addr = if let Some(p) = dest_peer_port {
        format!("{dest_peer_pubkey}@127.0.0.1:{p}")
    } else {
        dest_peer_pubkey.to_string()
    };
    let payload = OpenChannelRequest {
        peer_pubkey_and_opt_addr,
        capacity_sat: capacity_sat.unwrap_or(100_000),
        push_msat: push_msat.unwrap_or(0),
        asset_amount,
        asset_id: asset_id.map(|a| a.to_string()),
        push_asset_amount,
        public,
        with_anchors,
        fee_base_msat,
        fee_proportional_millionths,
        temporary_channel_id: temporary_channel_id.map(|t| t.to_string()),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/openchannel"))
        .json(&payload)
        .send()
        .await
        .unwrap();

    let status = res.status();
    if !status.is_success() {
        return Err(Box::new(res));
    }

    Ok(res.json::<OpenChannelResponse>().await.unwrap())
}

#[allow(clippy::too_many_arguments)]
async fn open_channel_with_custom_data(
    node_address: SocketAddr,
    dest_peer_pubkey: &str,
    dest_peer_port: Option<u16>,
    capacity_sat: Option<u64>,
    push_msat: Option<u64>,
    asset_amount: Option<u64>,
    asset_id: Option<&str>,
    push_asset_amount: Option<u64>,
    fee_base_msat: Option<u32>,
    fee_proportional_millionths: Option<u32>,
    temporary_channel_id: Option<&str>,
    with_anchors: bool,
) -> Channel {
    open_channel_funded_raw(
        node_address,
        dest_peer_pubkey,
        dest_peer_port,
        capacity_sat,
        push_msat,
        asset_amount,
        asset_id,
        push_asset_amount,
        fee_base_msat,
        fee_proportional_millionths,
        temporary_channel_id,
        with_anchors,
        true,
    )
    .await
    .expect("channel opening should succeed")
}

async fn post_asset_media(node_address: SocketAddr, file_path: &str) -> String {
    println!("posting asset media on node {node_address}");
    let file_bytes = tokio::fs::read(file_path).await.unwrap();
    let form =
        reqwest::multipart::Form::new().part("file", reqwest::multipart::Part::bytes(file_bytes));
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/postassetmedia"))
        .multipart(form)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<PostAssetMediaResponse>()
        .await
        .unwrap()
        .digest
}

async fn provide_out_of_band_ack(
    node_address: SocketAddr,
    recipient_id: &str,
) -> ProvideOutOfBandAckResponse {
    check_response_is_ok(provide_out_of_band_ack_res(node_address, recipient_id).await)
        .await
        .json::<ProvideOutOfBandAckResponse>()
        .await
        .unwrap()
}

async fn provide_out_of_band_ack_res(node_address: SocketAddr, recipient_id: &str) -> Response {
    println!("providing out-of-band ACK for recipient {recipient_id} on node {node_address}");
    let payload = ProvideOutOfBandAckRequest {
        recipient_id: recipient_id.to_string(),
    };
    reqwest::Client::new()
        .post(format!("http://{node_address}/provideoutofbandack"))
        .json(&payload)
        .send()
        .await
        .unwrap()
}

async fn provide_out_of_band_consignment(
    node_address: SocketAddr,
    consignment_bytes: Vec<u8>,
    media_files_bytes: Vec<Vec<u8>>,
) -> ProvideOutOfBandConsignmentResponse {
    println!(
        "providing out-of-band consignment ({} bytes, {} media files) on node {node_address}",
        consignment_bytes.len(),
        media_files_bytes.len(),
    );
    let mut form = reqwest::multipart::Form::new()
        .part("file", reqwest::multipart::Part::bytes(consignment_bytes));
    for media_bytes in media_files_bytes {
        form = form.part("media", reqwest::multipart::Part::bytes(media_bytes));
    }
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/provideoutofbandconsignment"))
        .multipart(form)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<ProvideOutOfBandConsignmentResponse>()
        .await
        .unwrap()
}

async fn refresh_transfers_raw(node_address: SocketAddr) -> Result<Response, reqwest::Error> {
    println!("refreshing transfers for node {node_address}");
    let payload = RefreshRequest {
        asset_id: None,
        filter: vec![],
        skip_sync: false,
    };
    reqwest::Client::new()
        .post(format!("http://{node_address}/refreshtransfers"))
        .json(&payload)
        .send()
        .await
}

async fn refresh_transfers(node_address: SocketAddr) -> RefreshResponse {
    let res = refresh_transfers_raw(node_address).await.unwrap();
    check_response_is_ok(res)
        .await
        .json::<RefreshResponse>()
        .await
        .unwrap()
}

// Best-effort refresh for nodes that may not be able to serve it yet
async fn refresh_transfers_tolerant(node_address: SocketAddr) {
    let _ = refresh_transfers_raw(node_address).await;
}

async fn restore(node_address: SocketAddr, backup_path: &str, password: &str) {
    println!("restoring backup for node {node_address} from {backup_path}");
    let payload = RestoreRequest {
        backup_path: backup_path.to_string(),
        password: password.to_string(),
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/restore"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap();
}

async fn rgb_invoice(
    node_address: SocketAddr,
    asset_id: Option<String>,
    witness: bool,
) -> RgbInvoiceResponse {
    rgb_invoice_with_assignment(node_address, asset_id, None, witness).await
}

async fn rgb_invoice_with_assignment(
    node_address: SocketAddr,
    asset_id: Option<String>,
    assignment: Option<Assignment>,
    witness: bool,
) -> RgbInvoiceResponse {
    rgb_invoice_raw(
        node_address,
        asset_id,
        assignment,
        witness,
        vec![PROXY_ENDPOINT_LOCAL.to_string()],
    )
    .await
}

async fn rgb_invoice_oob(
    node_address: SocketAddr,
    asset_id: Option<String>,
    assignment: Option<Assignment>,
    witness: bool,
) -> RgbInvoiceResponse {
    rgb_invoice_raw(node_address, asset_id, assignment, witness, vec![]).await
}

async fn rgb_invoice_raw(
    node_address: SocketAddr,
    asset_id: Option<String>,
    assignment: Option<Assignment>,
    witness: bool,
    transport_endpoints: Vec<String>,
) -> RgbInvoiceResponse {
    println!(
        "generating RGB invoice{}{}{} for node {node_address}",
        if let Some(id) = asset_id.as_ref() {
            format!(" for asset {id}")
        } else {
            s!("")
        },
        if let Some(assignment) = &assignment {
            format!(" with assignment {assignment:?}")
        } else {
            s!("")
        },
        if transport_endpoints.is_empty() {
            s!("")
        } else {
            format!(
                " with transport endpoints {}",
                transport_endpoints.join(", ")
            )
        }
    );
    let payload = RgbInvoiceRequest {
        min_confirmations: 1,
        asset_id,
        assignment,
        expiration_timestamp: OffsetDateTime::now_utc().unix_timestamp() as u64 + DURATION_SECONDS,
        witness,
        transport_endpoints,
        encryption: None,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/rgbinvoice"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<RgbInvoiceResponse>()
        .await
        .unwrap()
}

/// Build a [`Recipient`] for a recipient ID generated via one of the `rgb_invoice*` helpers
/// Build a [`Recipient`] paying the given RGB invoice, taking the recipient's public key and
/// encryption preference from it
fn recipient(
    invoice: &RgbInvoiceResponse,
    witness_data: Option<WitnessData>,
    assignment: Assignment,
    transport_endpoints: Vec<String>,
) -> Recipient {
    let invoice_data = Invoice::new(invoice.invoice.clone())
        .unwrap()
        .invoice_data();
    Recipient {
        recipient_id: invoice.recipient_id.clone(),
        witness_data,
        assignment,
        transport_endpoints,
        public_key: invoice_data.public_key,
        encryption: invoice_data.encryption.into(),
        expiration_timestamp: invoice_data.expiration_timestamp,
    }
}

async fn send_asset(
    node_address: SocketAddr,
    asset_id: &str,
    assignment: Assignment,
    invoice: &RgbInvoiceResponse,
    witness_data: Option<WitnessData>,
) {
    println!(
        "sending on-chain {assignment:?} of asset {asset_id} from node {node_address} to {}",
        invoice.recipient_id
    );
    let recipient_map = HashMap::from([(
        asset_id.to_string(),
        vec![recipient(
            invoice,
            witness_data,
            assignment,
            vec![PROXY_ENDPOINT_LOCAL.to_string()],
        )],
    )]);
    send_assets(node_address, recipient_map, true).await;
}

async fn send_assets(
    node_address: SocketAddr,
    recipient_map: HashMap<String, Vec<Recipient>>,
    donation: bool,
) -> String {
    println!(
        "batch sending {} asset(s) from node {node_address}",
        recipient_map.len()
    );
    let payload = SendRgbRequest {
        donation,
        fee_rate: FEE_RATE,
        min_confirmations: 1,
        expiration_timestamp: OffsetDateTime::now_utc().unix_timestamp() as u64 + DURATION_SECONDS,
        sender_transport_endpoint: Some(PROXY_ENDPOINT_LOCAL.to_string()),
        recipient_map,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/sendrgb"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<SendRgbResponse>()
        .await
        .unwrap()
        .txid
}

async fn send_btc(node_address: SocketAddr, amount: u64, address: &str) -> String {
    println!("sending {amount} on-chain BTC from node {node_address} to address {address}");
    let payload = SendBtcRequest {
        amount,
        address: address.to_string(),
        fee_rate: FEE_RATE,
        skip_sync: false,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/sendbtc"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<SendBtcResponse>()
        .await
        .unwrap()
        .txid
}

async fn send_payment_raw(node_address: SocketAddr, invoice: String) -> SendPaymentResponse {
    println!("sending LN payment for invoice {invoice} from node {node_address}");
    let payload = SendPaymentRequest {
        invoice,
        amt_msat: None,
        asset_id: None,
        asset_amount: None,
    };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/sendpayment"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<SendPaymentResponse>()
        .await
        .unwrap()
}

async fn send_payment(node_address: SocketAddr, invoice: String) -> Payment {
    send_payment_with_status(node_address, invoice, HTLCStatus::Succeeded).await
}

async fn send_payment_with_ln_balance(
    node_address: SocketAddr,
    counterparty_node_address: SocketAddr,
    invoice: String,
    initial_ln_balance_rgb: Option<u64>,
    counterparty_initial_ln_balance_rgb: Option<u64>,
) {
    let bolt11_invoice = Bolt11Invoice::from_str(&invoice).unwrap();

    let defer_guard = defer_payment_claimable(&bolt11_invoice.recover_payee_pub_key().to_string());
    let res = send_payment_raw(node_address, invoice).await;

    with_ln_balance_checks(
        node_address,
        counterparty_node_address,
        bolt11_invoice.rgb_contract_id().map(|c| c.to_string()),
        bolt11_invoice.rgb_amount(),
        initial_ln_balance_rgb,
        counterparty_initial_ln_balance_rgb,
        // TODO: remove unwrap once RGB offers are enabled
        &res.payment_hash.unwrap(),
        defer_guard,
    )
    .await;
}

async fn send_payment_with_status(
    node_address: SocketAddr,
    invoice: String,
    expected_status: HTLCStatus,
) -> Payment {
    let send_payment = send_payment_raw(node_address, invoice).await;
    wait_for_ln_payment(
        node_address,
        // TODO: remove unwrap once RGB offers are enabled
        &send_payment.payment_hash.unwrap(),
        expected_status,
    )
    .await
}

async fn shutdown(node_sockets: &[SocketAddr]) {
    // shutdown nodes
    for node_address in node_sockets {
        println!("shutting down node {node_address}");
        let res = reqwest::Client::new()
            .post(format!("http://{node_address}/shutdown"))
            .send()
            .await
            .unwrap();
        check_response_is_ok(res).await;
    }
    // check node sockets have been released
    let t_0 = OffsetDateTime::now_utc();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let mut all_sockets_available = true;
        let mut last_checked = node_sockets[0];
        for node_socket in node_sockets {
            last_checked = *node_socket;
            if TcpListener::bind(*node_socket).await.is_err() {
                all_sockets_available = false;
            }
        }
        if all_sockets_available {
            break;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 10.0 {
            panic!("node sockets not becoming available (last checked: {last_checked})")
        }
    }
}

// Total spendable BTC across the vanilla and colored wallets
async fn spendable_sats(node_address: SocketAddr) -> u64 {
    let balance = btc_balance(node_address).await;
    balance.vanilla.spendable + balance.colored.spendable
}

async fn taker(node_address: SocketAddr, swapstring: String) -> EmptyResponse {
    println!("taking swap {swapstring} on node {node_address}");
    let payload = TakerRequest { swapstring };
    let res = reqwest::Client::new()
        .post(format!("http://{node_address}/taker"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap()
}

// the sync mode the suite unlocks its nodes with: block-sync against the local bitcoind when that
// backend is available, falling back to transaction-sync against the local electrs otherwise
fn default_ldk_chain_sync() -> LdkChainSync {
    #[cfg(feature = "block-sync")]
    return LdkChainSync::BlockSync {
        bitcoind_rpc_username: s!("user"),
        bitcoind_rpc_password: s!("password"),
        bitcoind_rpc_host: s!("localhost"),
        bitcoind_rpc_port: 18443,
    };
    #[cfg(not(feature = "block-sync"))]
    return LdkChainSync::TransactionSync {
        indexer_url: ELECTRUM_URL_REGTEST.to_string(),
    };
}

fn unlock_req(password: &str) -> UnlockRequest {
    unlock_req_with(
        password,
        default_ldk_chain_sync(),
        ELECTRUM_URL_REGTEST.to_string(),
        None,
    )
}

// `indexer_url` and `bitcoind_auth` select the indexer used by the RGB wallet
fn unlock_req_with(
    password: &str,
    ldk_chain_sync: LdkChainSync,
    indexer_url: String,
    bitcoind_auth: Option<BitcoindAuth>,
) -> UnlockRequest {
    UnlockRequest {
        password: password.to_string(),
        ldk_chain_sync,
        indexer_url,
        bitcoind_auth,
        evm_chains: HashMap::new(),
        announce_addresses: vec![],
        announce_alias: Some(s!("RLN_alias")),
    }
}

async fn unlock_res(node_address: SocketAddr, password: &str) -> Response {
    unlock_res_with(
        node_address,
        password,
        default_ldk_chain_sync(),
        ELECTRUM_URL_REGTEST.to_string(),
        None,
    )
    .await
}

async fn unlock_res_with(
    node_address: SocketAddr,
    password: &str,
    ldk_chain_sync: LdkChainSync,
    indexer_url: String,
    bitcoind_auth: Option<BitcoindAuth>,
) -> Response {
    println!("unlocking node {node_address}");
    let payload = unlock_req_with(password, ldk_chain_sync, indexer_url, bitcoind_auth);
    reqwest::Client::new()
        .post(format!("http://{node_address}/unlock"))
        .json(&payload)
        .send()
        .await
        .unwrap()
}

// Output values (in sats) of an on-chain transaction
fn tx_output_sats(txid: &str) -> Vec<u64> {
    let raw_tx = bitcoind(&["getrawtransaction", txid, "true"]);
    let tx: serde_json::Value = serde_json::from_str(&raw_tx).expect("valid tx JSON");
    tx["vout"]
        .as_array()
        .expect("vout array")
        .iter()
        .map(|v| {
            Amount::from_btc(v["value"].as_f64().expect("output value"))
                .expect("valid amount")
                .to_sat()
        })
        .collect()
}

async fn unlock(node_address: SocketAddr, password: &str) {
    unlock_with(
        node_address,
        password,
        default_ldk_chain_sync(),
        ELECTRUM_URL_REGTEST.to_string(),
        None,
    )
    .await
}

async fn unlock_with(
    node_address: SocketAddr,
    password: &str,
    ldk_chain_sync: LdkChainSync,
    indexer_url: String,
    bitcoind_auth: Option<BitcoindAuth>,
) {
    let res = unlock_res_with(
        node_address,
        password,
        ldk_chain_sync,
        indexer_url,
        bitcoind_auth,
    )
    .await;
    check_response_is_ok(res)
        .await
        .json::<EmptyResponse>()
        .await
        .unwrap();
}

async fn wait_for_balance(node_address: SocketAddr, asset_id: &str, expected_balance: u64) {
    println!(
        "waiting for balance of asset {asset_id} to become {expected_balance} \
              on node {node_address}"
    );
    let t_0 = OffsetDateTime::now_utc();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let balance = asset_balance_spendable(node_address, asset_id).await;
        if balance == expected_balance {
            break;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 70.0 {
            panic!("balance ({balance}) is not becoming the expected one ({expected_balance})");
        }
        refresh_transfers(node_address).await;
    }
}

async fn wait_for_height(node_address: SocketAddr, expected_height: u32) {
    println!("waiting for height to become {expected_height} on node {node_address}");
    let t_0 = OffsetDateTime::now_utc();
    loop {
        let height = network_info(node_address).await.height;
        if height == expected_height {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 10.0 {
            panic!("height ({height}) is not becoming the expected one ({expected_height})");
        }
    }
}

async fn wait_for_ln_balance(node_address: SocketAddr, asset_id: &str, expected_balance: u64) {
    println!(
        "waiting for LN balance for asset {asset_id} to become {expected_balance} \
              on node {node_address}"
    );
    let t_0 = OffsetDateTime::now_utc();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let balance = asset_balance_offchain_outbound(node_address, asset_id).await;
        if balance == expected_balance {
            break;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 70.0 {
            panic!("balance ({balance}) is not becoming the expected one ({expected_balance})");
        }
    }
}

async fn wait_for_usable_channels(node_address: SocketAddr, expected_num_usable_channels: usize) {
    let t_0 = OffsetDateTime::now_utc();
    loop {
        let node_info = node_info(node_address).await;
        let num_usable_channels = node_info.num_usable_channels;
        if num_usable_channels == expected_num_usable_channels {
            break;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 10.0 {
            panic!(
                "num of usable channels ({num_usable_channels:?}) is not becoming the expected \
                one ({expected_num_usable_channels:?})"
            );
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

// a payment routed through a channel between other nodes needs that channel in the payer's network
// graph, which the payer only learns via gossip some time after the channel has become ready
async fn wait_for_network_channels(node_address: SocketAddr, expected_num_network_channels: usize) {
    println!(
        "waiting for {expected_num_network_channels} channels in the network graph of node \
        {node_address}"
    );
    let t_0 = OffsetDateTime::now_utc();
    loop {
        let num_network_channels = node_info(node_address).await.network_channels;
        if num_network_channels == expected_num_network_channels {
            break;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 30.0 {
            panic!(
                "num of network channels ({num_network_channels:?}) is not becoming the expected \
                one ({expected_num_network_channels:?})"
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

async fn wait_for_ln_payment(
    node_address: SocketAddr,
    payment_hash: &str,
    expected_status: HTLCStatus,
) -> Payment {
    println!(
        "waiting for LN payment {payment_hash} to become {expected_status:?} on node {node_address}"
    );
    let t_0 = OffsetDateTime::now_utc();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if let Some(payment) =
            check_payment_status(node_address, payment_hash, expected_status).await
        {
            return payment;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 40.0 {
            panic!("cannot find payment in status {expected_status}")
        }
    }
}

async fn wait_for_swap_status(
    node_address: SocketAddr,
    payment_hash: &str,
    expected_status: SwapStatus,
) {
    println!(
        "waiting for status for swap with payment hash {payment_hash} to become \
        {expected_status:?} on node {node_address}",
    );
    let t_0 = OffsetDateTime::now_utc();
    loop {
        let swaps = list_swaps(node_address).await;
        let swap = swaps
            .maker
            .iter()
            .chain(swaps.taker.iter())
            .find(|s| s.payment_hash == payment_hash)
            .unwrap();
        let status = &swap.status;
        if status == &expected_status {
            break;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 70.0 {
            panic!("status ({status:?}) is not becoming the expected one ({expected_status:?})");
        }
        tokio::time::sleep(std::time::Duration::from_secs_f32(0.5)).await;
    }
}

#[derive(Clone, Debug)]
struct Miner {
    no_mine_count: u32,
}

impl Miner {
    fn mine(&self, num_blocks: u16) -> bool {
        if self.no_mine_count > 0 {
            return false;
        }
        bitcoind(&["-rpcwallet=miner", "-generate", &num_blocks.to_string()]);
        true
    }

    fn stop_mining(&mut self) {
        self.no_mine_count += 1;
    }

    fn resume_mining(&mut self) {
        if self.no_mine_count > 0 {
            self.no_mine_count -= 1;
        }
    }
}

fn mine(resume: bool) {
    mine_n_blocks(resume, 1)
}

fn mine_n_blocks(resume: bool, num_blocks: u16) {
    let t_0 = OffsetDateTime::now_utc();
    if resume {
        resume_mining();
    }
    let mut last_result = false;
    while !last_result {
        let miner = MINER.read();
        last_result = miner
            .as_ref()
            .expect("MINER has been initialized")
            .mine(num_blocks);
        drop(miner);
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 120.0 {
            eprintln!("forcibly breaking mining wait");
            resume_mining();
        }
        if !last_result {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    wait_electrs_sync();
    #[cfg(all(feature = "esplora", feature = "transaction-sync"))]
    if WAIT_ESPLORA_SYNC.load(Ordering::SeqCst) {
        wait_esplora_sync();
    }
}

fn stop_mining() {
    MINER
        .write()
        .expect("MINER has been initialized")
        .stop_mining()
}

fn resume_mining() {
    MINER
        .write()
        .expect("MINER has been initialized")
        .resume_mining()
}

fn get_block_count() -> u32 {
    bitcoind(&["getblockcount"])
        .parse::<u32>()
        .expect("could not parse blockcount")
}

// the esplora indexer catches up with bitcoind independently of electrs, so a node syncing
// through it needs its own wait after mining
#[cfg(all(feature = "esplora", feature = "transaction-sync"))]
fn wait_esplora_sync() {
    let t_0 = OffsetDateTime::now_utc();
    let blockcount = get_block_count();
    let client = esplora_client::Builder::new(ESPLORA_URL_REGTEST).build_blocking();
    loop {
        if client.get_height().is_ok_and(|height| height >= blockcount) {
            break;
        };
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 30.0 {
            panic!("esplora not syncing with bitcoind");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn wait_electrs_sync() {
    let t_0 = OffsetDateTime::now_utc();
    let blockcount = get_block_count();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let synced = electrum_client::Client::new(ELECTRUM_URL_REGTEST)
            .is_ok_and(|electrum| electrum.block_header(blockcount as usize).is_ok());
        if synced {
            break;
        };
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 30.0 {
            panic!("electrs not syncing with bitcoind");
        }
    }
}

pub(crate) fn initialize() {
    INIT.call_once(|| {
        if std::env::var("SKIP_INIT").is_ok() {
            println!("skipping services initialization");
            return;
        }
        println!("starting test services...");
        let output = Command::new("./regtest.sh")
            .args(["start"])
            .output()
            .expect("failed to start test services");
        if !output.status.success() {
            println!("{output:?}");
            panic!("failed to start test services");
        }
    });
}

lazy_static! {
    static ref MOCK_FEE: Mutex<Option<u32>> = Mutex::new(None);
}

pub fn mock_fee(fee: u32) -> u32 {
    let mock = MOCK_FEE.lock().unwrap().take();
    if let Some(fee) = mock {
        println!("mocking fee");
        fee
    } else {
        fee
    }
}

mod authentication;
mod backup_and_restore;
// node3 keeps using electrum, to check the two indexers interoperate
#[cfg(all(feature = "bitcoind", feature = "electrum"))]
mod bitcoind_indexer;
mod close_coop_nobtc_acceptor;
mod close_coop_other_side;
mod close_coop_standard;
mod close_coop_vanilla;
mod close_coop_zero_balance;
mod close_force_nobtc_acceptor;
mod close_force_other_side;
mod close_force_pending_htlc;
mod close_force_standard;
mod concurrent_btc_payments;
mod concurrent_openchannel;
mod diverted_funding_assets;
mod drop_funding_signed;
#[cfg(all(feature = "transaction-sync", feature = "electrum"))]
mod electrum_opret_confirm;
mod evm_chains;
mod fail_transfers;
mod funding_inflation_right;
mod funding_media_withheld;
mod funding_reject_list;
mod getchannelid;
mod htlc_amount_checks;
#[cfg(unix)]
mod inflate;
mod init;
mod invoice;
mod issue;
mod junk_consignment_vanilla_bypass;
mod link;
mod lock_unlock_changepassword;
mod missing_acceptor;
mod multi_hop;
mod multi_open_close;
mod open_after_double_send;
mod openchannel_fail;
mod openchannel_media;
mod openchannel_no_indexer;
mod openchannel_optional_addr;
mod openchannel_push_asset_amount;
mod openchannel_retry_after_failed_funding;
mod out_of_band;
mod path_traversal;
mod payment;
mod push_asset_amount_above_chan_amt;
mod refuse_high_fees;
mod restart;
mod send_receive;
mod swap_assets_liquidity_both_ways;
mod swap_reverse_same_channel;
mod swap_roundtrip_assets;
mod swap_roundtrip_buy;
mod swap_roundtrip_buy_same_channel;
mod swap_roundtrip_fail_amount_maker;
mod swap_roundtrip_fail_amount_taker;
mod swap_roundtrip_fail_btc2btc;
mod swap_roundtrip_fail_forward;
mod swap_roundtrip_fail_invalid_asset_from;
mod swap_roundtrip_fail_invalid_asset_to;
mod swap_roundtrip_fail_same_asset;
mod swap_roundtrip_fail_timeout;
mod swap_roundtrip_fail_whitelist;
mod swap_roundtrip_multihop_asset_asset;
mod swap_roundtrip_multihop_buy;
mod swap_roundtrip_multihop_sell;
mod swap_roundtrip_sell;
#[cfg(feature = "transaction-sync")]
mod transaction_sync;
mod upload_asset_media;
mod vanilla_payment_on_rgb_channel;
