use amplify::{map, s};
use bitcoin::blockdata::locktime::absolute::LockTime;
use bitcoin::hex::DisplayHex;
use bitcoin::psbt::{ExtractTxError, Psbt};
use bitcoin::secp256k1::{All, PublicKey, Secp256k1};
use bitcoin::{io, Amount, Network};
use bitcoin::{BlockHash, TxOut};
use bitcoin_bech32::WitnessProgram;
#[cfg(feature = "block-sync")]
use lightning::chain;
#[cfg(feature = "transaction-sync")]
use lightning::chain::Confirm;
use lightning::chain::{chainmonitor, ChannelMonitorUpdateStatus};
use lightning::chain::{BestBlock, Filter};
use lightning::events::bump_transaction::{BumpTransactionEventHandler, Wallet};
use lightning::events::{Event, PaymentFailureReason, PaymentPurpose, ReplayEvent};
use lightning::impl_writeable_tlv_based;
use lightning::ln::channelmanager::{self, PaymentId, RecentPaymentDetails};
use lightning::ln::channelmanager::{
    ChainParameters, ChannelManagerReadArgs, SimpleArcChannelManager,
};
use lightning::ln::msgs::SocketAddress;
use lightning::ln::peer_handler::{
    IgnoringMessageHandler, MessageHandler, PeerManager as LdkPeerManager,
};
use lightning::ln::types::ChannelId;
use lightning::onion_message::messenger::{
    DefaultMessageRouter, OnionMessenger as LdkOnionMessenger,
};
use lightning::rgb_utils::{
    get_rgb_channel_info_pending, is_channel_rgb, parse_rgb_payment_info, read_rgb_transfer_info,
    register_rgb_wallet, update_rgb_channel_amount, write_rgb_channel_info, STATIC_BLINDING,
};
use lightning::routing::gossip;
use lightning::routing::gossip::{NodeId, P2PGossipSync};
use lightning::routing::router::DefaultRouter;
use lightning::routing::scoring::{ProbabilisticScorer, ProbabilisticScoringFeeParameters};
use lightning::routing::utxo::UtxoLookup;
use lightning::sign::{
    EntropySource, InMemorySigner, KeysManager, NodeSigner, OutputSpender,
    SpendableOutputDescriptor,
};
use lightning::types::payment::{PaymentHash, PaymentPreimage};
use lightning::util::config::UserConfig;
use lightning::util::hash_tables::hash_map::Entry;
use lightning::util::hash_tables::HashMap as LdkHashMap;
use lightning::util::persist::{
    KVStoreSync, MonitorUpdatingPersister, OUTPUT_SWEEPER_PERSISTENCE_KEY,
    OUTPUT_SWEEPER_PERSISTENCE_PRIMARY_NAMESPACE, OUTPUT_SWEEPER_PERSISTENCE_SECONDARY_NAMESPACE,
};
use lightning::util::ser::{ReadableArgs, Writeable};
use lightning::util::sweep as ldk_sweep;
use lightning_background_processor::{process_events_async, GossipSync, NO_LIQUIDITY_MANAGER};
#[cfg(feature = "block-sync")]
use lightning_block_sync::{init, poll, SpvClient, UnboundedCache};
use lightning_dns_resolver::OMDomainResolver;
use lightning_invoice::PaymentSecret;
use lightning_net_tokio::SocketDescriptor;
use lightning_persister::fs_store::FilesystemStore;
use rand::Rng;
use rgb_lib::{
    bdk_wallet::keys::{bip39::Mnemonic, DerivableKey, ExtendedKey},
    bitcoin::{
        bip32::{ChildNumber, Xpriv},
        psbt::Psbt as RgbLibPsbt,
        secp256k1::Secp256k1 as Secp256k1_30,
        ScriptBuf,
    },
    keys::WitnessVersion,
    no_wallet::{recipient_id_from_script_buf, script_buf_from_recipient_id},
    wallet::{
        check_indexer_url,
        rust_only::{load_fascia, AssetColoringInfo, ColoringInfo},
        utils::get_account_data,
        BitcoindAuth, DatabaseType, EvmChain as RgbLibEvmChain, IndexerConfig, IndexerProtocol,
        OnlineOptions, Recipient, SinglesigKeys, Wallet as RgbLibWallet, WalletData, WitnessData,
    },
    AssetSchema, Assignment, BitcoinNetwork, ConsignmentExt, ContractId, Encryption,
    Error as RgbLibError, FileContent, RgbTransfer, RgbTxid, WitnessOrd,
};
use std::collections::HashMap;
use std::convert::TryInto;
use std::fs;
use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::BufReader;
use std::net::ToSocketAddrs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::str::FromStr;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
#[cfg(test)]
use std::time::Instant;
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;
use tokio::runtime::Handle;
use tokio::sync::watch::Sender;
use tokio::task::{JoinHandle, JoinSet};

use crate::disk::{
    self, FilesystemLogger, CHANNEL_IDS_FNAME, CHANNEL_PEER_DATA, INBOUND_PAYMENTS_FNAME,
    MAKER_SWAPS_FNAME, OUTBOUND_PAYMENTS_FNAME, OUTPUT_SPENDER_TXES, TAKER_SWAPS_FNAME,
};
use crate::error::APIError;
#[cfg(feature = "block-sync")]
use crate::ldk_chain_backend::block_sync::{BitcoindClient, BlockSyncGossipVerifier};
#[cfg(feature = "transaction-sync")]
use crate::ldk_chain_backend::sync_chain_data;
#[cfg(feature = "transaction-sync")]
use crate::ldk_chain_backend::transaction_sync::{
    IndexerClient, IndexerGossipVerifier, IndexerSyncClient,
};
use crate::ldk_chain_backend::{ChainBackend, ChainSetup, DynBroadcaster, DynFeeEstimator};
use crate::rgb::{get_rgb_channel_info_optional, RgbLibWalletWrapper};
use crate::rgb_file_transfer::{
    PeerChannelGate, RgbFileTransferHandler, REASSEMBLY_SWEEP_INTERVAL,
};
use crate::routes::{HTLCStatus, LdkChainSync, SwapStatus, UnlockRequest, DUST_LIMIT_MSAT};
use crate::swap::SwapData;
use crate::utils::{
    check_port_is_available, connect_peer_if_necessary, do_connect_peer, get_current_timestamp,
    hex_str, AppState, StaticState, UnlockedAppState,
};
use crate::FATAL_ERROR;

/// The settings of the RGB wallet of the node, stored in `data_dir`
pub(crate) fn rgb_wallet_data(data_dir: String, bitcoin_network: BitcoinNetwork) -> WalletData {
    // IFA and BFA can't be used on mainnet
    let supported_schemas = if bitcoin_network == BitcoinNetwork::Mainnet {
        vec![AssetSchema::Nia, AssetSchema::Cfa, AssetSchema::Uda]
    } else {
        vec![
            AssetSchema::Nia,
            AssetSchema::Cfa,
            AssetSchema::Uda,
            AssetSchema::Ifa,
            AssetSchema::Bfa,
        ]
    };
    WalletData {
        data_dir,
        bitcoin_network,
        database_type: DatabaseType::Sqlite,
        max_allocations_per_utxo: 1,
        supported_schemas,
        allow_reckless_schemas: false,
        address_reuse_vanilla: false,
        address_reuse_colored_auto: false,
    }
}

pub(crate) const FEE_RATE: u64 = 7;
pub(crate) const UTXO_SIZE_SAT: u32 = 32000;
pub(crate) const MIN_CHANNEL_CONFIRMATIONS: u8 = 6;
const RGB_TRANSFER_CHAN_EXPIRATION_SECS: u64 = 86400;
const VANILLA_SYNC_LOOKBACK: u32 = 20;
/// Grace period for failed witness receive (in seconds)
const FAILED_WITNESS_RECEIVE_GRACE_SECS: u32 = 7 * 24 * 60 * 60;

// Test-only: while set, the node with this pubkey defers claiming incoming payments; handling of
// the PaymentClaimable event is suspended until the gate is cleared
#[cfg(test)]
pub(crate) static DEFER_PAYMENT_CLAIMABLE_ON_NODE: Mutex<Option<PublicKey>> = Mutex::new(None);

// Test-only: whether a payment has been deferred via DEFER_PAYMENT_CLAIMABLE_ON_NODE since the
// gate was set. This is a flag rather than a count because a node handles its events sequentially:
// while a PaymentClaimable is being deferred no further event is handled, so at most one payment
// can be deferred at a time
#[cfg(test)]
pub(crate) static PAYMENT_CLAIMABLE_DEFERRED: AtomicBool = AtomicBool::new(false);

// Test-only: a payment is never deferred for longer than this, so that a test failing to release
// the gate fails on its own assertions instead of hanging the node's event handling
#[cfg(test)]
const MAX_PAYMENT_DEFERRAL: Duration = Duration::from_secs(60);

#[cfg(test)]
pub(crate) static IGNORE_INBOUND_CHANNELS_ON_NODE: Mutex<Option<PublicKey>> = Mutex::new(None);

// Test-only: the node with this pubkey holds incoming payments instead of claiming them, keeping
// their HTLCs pending
#[cfg(test)]
pub(crate) static HOLD_PAYMENT_CLAIMABLE_ON_NODE: Mutex<Option<PublicKey>> = Mutex::new(None);

// Test-only: number of payments held via HOLD_PAYMENT_CLAIMABLE_ON_NODE
#[cfg(test)]
pub(crate) static HELD_PAYMENT_CLAIMABLE_COUNT: AtomicUsize = AtomicUsize::new(0);

// Test-only: the node with this pubkey emits a `push_asset_amount` greater than the channel asset
// amount on the wire in `open_channel`, regardless of the value validated by its REST layer. Used
// to model a channel counterparty whose wire client is not bound by the sender-side clamp.
#[cfg(test)]
pub(crate) static FORCE_PUSH_ASSET_AMOUNT_ON_NODE: Mutex<Option<PublicKey>> = Mutex::new(None);

// Test-only: the node with this pubkey sends a junk consignment when funding a vanilla channel
#[cfg(test)]
pub(crate) static INJECT_FAKE_CONSIGNMENT_ON_VANILLA_OPEN_ON_NODE: Mutex<Option<PublicKey>> =
    Mutex::new(None);

// Test-only: the node with this pubkey never funds the colored channels it opens
#[cfg(test)]
pub(crate) static LEAVE_COLORED_OPEN_UNFUNDED_ON_NODE: Mutex<Option<PublicKey>> = Mutex::new(None);

// Test-only: the node with this pubkey funds its colored channels with a TX that sends the channel
// assets, sealed with the static blinding, to its own address at vout 1 and puts the channel
// funding output at vout 2, with a single unit of the asset
#[cfg(test)]
pub(crate) static DIVERT_COLORED_FUNDING_ASSETS_ON_NODE: Mutex<Option<PublicKey>> =
    Mutex::new(None);

// Test-only: the node with this pubkey, when initiating a colored channel, assigns to the funding
// output an inflation right instead of the channel asset amount. Used to model a channel initiator
// crafting a funding consignment that pays the acceptor something unable to fund a channel.
#[cfg(test)]
pub(crate) static FORCE_FUNDING_INFLATION_RIGHT_ON_NODE: Mutex<Option<PublicKey>> =
    Mutex::new(None);

// Test-only: the node with this pubkey, when initiating a colored channel, doesn't send the media
// of the channel asset. Used to model a channel initiator withholding the media the acceptor needs
// to accept the funding.
#[cfg(test)]
pub(crate) static WITHHOLD_FUNDING_MEDIA_ON_NODE: Mutex<Option<PublicKey>> = Mutex::new(None);

// Test-only: whether the given override targets the node we are running as
#[cfg(test)]
pub(crate) fn node_override_matches(
    target: &Mutex<Option<PublicKey>>,
    our_node_id: PublicKey,
) -> bool {
    target
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|id| *id == our_node_id)
}

#[cfg(test)]
pub(crate) static FORCE_NEXT_INTERCEPTED_SWAP_RGB_FORWARD_FAILURE: AtomicBool =
    AtomicBool::new(false);

#[cfg(test)]
const TEST_RGB_FORWARD_FAILURE_EXCESS_AMOUNT: u64 = 1;

pub(crate) struct LdkBackgroundServices {
    stop_processing: Arc<AtomicBool>,
    peer_manager: Arc<PeerManager>,
    bp_exit: Sender<()>,
    background_processor: Option<JoinHandle<Result<(), io::Error>>>,
    chain_sync: Option<JoinHandle<()>>,
    background_tasks: BackgroundTasks,
}

/// The tasks LDK is left with in the background that stopping it aborts, e.g. the ones connecting
/// to peers: a peer connected after the stop would make LDK operate its channels with nothing
/// else running anymore, not even the RGB wallet it needs to do so.
#[derive(Clone, Default)]
pub(crate) struct BackgroundTasks(Arc<Mutex<JoinSet<()>>>);

impl BackgroundTasks {
    pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut tasks = self.0.lock().unwrap();
        // forget the tasks that completed
        while tasks.try_join_next().is_some() {}
        tasks.spawn(task);
    }

    /// Abort the tasks and wait for them to be gone
    async fn shutdown(&self) {
        let mut tasks = std::mem::take(&mut *self.0.lock().unwrap());
        tasks.shutdown().await;
    }
}

/// What is left to wait for once LDK has been told to stop
struct StoppingLdk {
    peer_manager: Arc<PeerManager>,
    background_processor: Option<JoinHandle<Result<(), io::Error>>>,
    chain_sync: Option<JoinHandle<()>>,
    background_tasks: BackgroundTasks,
}

#[derive(Clone, Debug)]
pub(crate) struct PaymentInfo {
    pub(crate) preimage: Option<PaymentPreimage>,
    pub(crate) secret: Option<PaymentSecret>,
    pub(crate) status: HTLCStatus,
    pub(crate) amt_msat: Option<u64>,
    pub(crate) created_at: u64,
    pub(crate) updated_at: u64,
    pub(crate) payee_pubkey: PublicKey,
    pub(crate) expires_at: Option<u64>,
    pub(crate) description: Option<String>,
    pub(crate) description_hash: Option<[u8; 32]>,
}

impl_writeable_tlv_based!(PaymentInfo, {
    (0, preimage, required),
    (2, secret, required),
    (4, status, required),
    (6, amt_msat, required),
    (8, created_at, required),
    (10, updated_at, required),
    (12, payee_pubkey, required),
    (14, expires_at, option),
    (16, description, option),
    (18, description_hash, option),
});

pub(crate) struct InboundPaymentInfoStorage {
    pub(crate) payments: LdkHashMap<PaymentHash, PaymentInfo>,
}

impl_writeable_tlv_based!(InboundPaymentInfoStorage, {
    (0, payments, required),
});

pub(crate) struct OutboundPaymentInfoStorage {
    pub(crate) payments: LdkHashMap<PaymentId, PaymentInfo>,
}

impl_writeable_tlv_based!(OutboundPaymentInfoStorage, {
    (0, payments, required),
});

pub(crate) struct SwapMap {
    pub(crate) swaps: LdkHashMap<PaymentHash, SwapData>,
}

impl_writeable_tlv_based!(SwapMap, {
    (0, swaps, required),
});

pub(crate) struct ChannelIdsMap {
    pub(crate) channel_ids: LdkHashMap<ChannelId, ChannelId>,
}

impl_writeable_tlv_based!(ChannelIdsMap, {
    (0, channel_ids, required),
});

impl UnlockedAppState {
    pub(crate) fn add_maker_swap(&self, payment_hash: PaymentHash, swap: SwapData) {
        let mut maker_swaps = self.get_maker_swaps();
        maker_swaps.swaps.insert(payment_hash, swap);
        self.save_maker_swaps(maker_swaps);
    }

    pub(crate) fn update_maker_swap_status(&self, payment_hash: &PaymentHash, status: SwapStatus) {
        let mut maker_swaps = self.get_maker_swaps();
        let maker_swap = maker_swaps.swaps.get_mut(payment_hash).unwrap();
        match &status {
            SwapStatus::Succeeded | SwapStatus::Failed | SwapStatus::Expired => {
                maker_swap.completed_at = Some(get_current_timestamp())
            }
            SwapStatus::Pending => maker_swap.initiated_at = Some(get_current_timestamp()),
            SwapStatus::Waiting => panic!("this doesn't make sense: swap starts in Waiting status"),
        }
        maker_swap.status = status;
        self.save_maker_swaps(maker_swaps);
    }

    pub(crate) fn is_maker_swap(&self, payment_hash: &PaymentHash) -> bool {
        self.maker_swaps().contains_key(payment_hash)
    }

    pub(crate) fn add_taker_swap(&self, payment_hash: PaymentHash, swap: SwapData) {
        let mut taker_swaps = self.get_taker_swaps();
        taker_swaps.swaps.insert(payment_hash, swap);
        self.save_taker_swaps(taker_swaps);
    }

    pub(crate) fn update_taker_swap_status(&self, payment_hash: &PaymentHash, status: SwapStatus) {
        let mut taker_swaps = self.get_taker_swaps();
        let taker_swap = taker_swaps.swaps.get_mut(payment_hash).unwrap();
        match &status {
            SwapStatus::Succeeded | SwapStatus::Failed | SwapStatus::Expired => {
                taker_swap.completed_at = Some(get_current_timestamp())
            }
            SwapStatus::Pending => taker_swap.initiated_at = Some(get_current_timestamp()),
            SwapStatus::Waiting => panic!("this doesn't make sense: swap starts in Waiting status"),
        }
        taker_swap.status = status;
        self.save_taker_swaps(taker_swaps);
    }

    pub(crate) fn is_taker_swap(&self, payment_hash: &PaymentHash) -> bool {
        self.taker_swaps().contains_key(payment_hash)
    }

    fn save_maker_swaps(&self, swaps: MutexGuard<SwapMap>) {
        self.fs_store
            .write("", "", MAKER_SWAPS_FNAME, swaps.encode())
            .unwrap();
    }

    fn save_taker_swaps(&self, swaps: MutexGuard<SwapMap>) {
        self.fs_store
            .write("", "", TAKER_SWAPS_FNAME, swaps.encode())
            .unwrap();
    }

    pub(crate) fn maker_swaps(&self) -> LdkHashMap<PaymentHash, SwapData> {
        self.get_maker_swaps().swaps.clone()
    }

    pub(crate) fn taker_swaps(&self) -> LdkHashMap<PaymentHash, SwapData> {
        self.get_taker_swaps().swaps.clone()
    }

    pub(crate) fn add_inbound_payment(&self, payment_hash: PaymentHash, payment_info: PaymentInfo) {
        let mut inbound = self.get_inbound_payments();
        inbound.payments.insert(payment_hash, payment_info);
        self.save_inbound_payments(inbound);
    }

    pub(crate) fn add_outbound_payment(
        &self,
        payment_id: PaymentId,
        payment_info: PaymentInfo,
    ) -> Result<(), APIError> {
        let mut outbound = self.get_outbound_payments();
        if let Some(existing_payment) = outbound.payments.get(&payment_id) {
            if !matches!(existing_payment.status, HTLCStatus::Failed) {
                return Err(APIError::DuplicatePayment(
                    existing_payment.status.to_string(),
                ));
            }
        }
        outbound.payments.insert(payment_id, payment_info);
        self.save_outbound_payments(outbound);
        Ok(())
    }

    fn fail_outbound_pending_payments(&self, recent_payments_payment_ids: Vec<PaymentId>) {
        let mut outbound = self.get_outbound_payments();
        let mut failed = false;
        for (payment_id, payment_info) in outbound
            .payments
            .iter_mut()
            .filter(|(_, i)| matches!(i.status, HTLCStatus::Pending))
        {
            if !recent_payments_payment_ids.contains(payment_id) {
                payment_info.status = HTLCStatus::Failed;
                payment_info.updated_at = get_current_timestamp();
                failed = true;
            }
        }
        if failed {
            self.save_outbound_payments(outbound);
        }
    }

    pub(crate) fn list_updated_inbound_payments(&self) -> LdkHashMap<PaymentHash, PaymentInfo> {
        let now = get_current_timestamp();
        let mut inbound = self.get_inbound_payments();
        let mut failed = false;
        for (_, payment_info) in inbound
            .payments
            .iter_mut()
            .filter(|(_, i)| matches!(i.status, HTLCStatus::Pending))
        {
            if let Some(expires_at) = payment_info.expires_at {
                if now > expires_at {
                    payment_info.status = HTLCStatus::Failed;
                    payment_info.updated_at = now;
                    failed = true;
                }
            }
        }
        let payments = inbound.payments.clone();
        if failed {
            self.save_inbound_payments(inbound);
        }
        payments
    }

    pub(crate) fn inbound_payments(&self) -> LdkHashMap<PaymentHash, PaymentInfo> {
        self.get_inbound_payments().payments.clone()
    }

    pub(crate) fn outbound_payments(&self) -> LdkHashMap<PaymentId, PaymentInfo> {
        self.get_outbound_payments().payments.clone()
    }

    fn save_inbound_payments(&self, inbound: MutexGuard<InboundPaymentInfoStorage>) {
        self.fs_store
            .write("", "", INBOUND_PAYMENTS_FNAME, inbound.encode())
            .unwrap();
    }

    fn save_outbound_payments(&self, outbound: MutexGuard<OutboundPaymentInfoStorage>) {
        self.fs_store
            .write("", "", OUTBOUND_PAYMENTS_FNAME, outbound.encode())
            .unwrap();
    }

    fn upsert_inbound_payment(
        &self,
        payment_hash: PaymentHash,
        status: HTLCStatus,
        preimage: Option<PaymentPreimage>,
        secret: Option<PaymentSecret>,
        amt_msat: Option<u64>,
        payee_pubkey: PublicKey,
    ) {
        let mut inbound = self.get_inbound_payments();
        match inbound.payments.entry(payment_hash) {
            Entry::Occupied(mut e) => {
                let payment_info = e.get_mut();
                payment_info.status = status;
                payment_info.preimage = preimage;
                payment_info.secret = secret;
                if amt_msat.is_some() {
                    payment_info.amt_msat = amt_msat;
                }
                payment_info.updated_at = get_current_timestamp();
            }
            Entry::Vacant(e) => {
                let created_at = get_current_timestamp();
                e.insert(PaymentInfo {
                    preimage,
                    secret,
                    status,
                    amt_msat,
                    created_at,
                    updated_at: created_at,
                    payee_pubkey,
                    expires_at: None,
                    description: None,
                    description_hash: None,
                });
            }
        }
        self.save_inbound_payments(inbound);
    }

    pub(crate) fn update_outbound_payment(
        &self,
        payment_id: PaymentId,
        status: HTLCStatus,
        preimage: Option<PaymentPreimage>,
    ) -> PaymentInfo {
        let mut outbound = self.get_outbound_payments();
        let payment_info = outbound.payments.get_mut(&payment_id).unwrap();
        payment_info.status = status;
        payment_info.preimage = preimage;
        payment_info.updated_at = get_current_timestamp();
        let payment = (*payment_info).clone();
        self.save_outbound_payments(outbound);
        payment
    }

    pub(crate) fn update_outbound_payment_status(&self, payment_id: PaymentId, status: HTLCStatus) {
        let mut outbound = self.get_outbound_payments();
        let payment_info = outbound.payments.get_mut(&payment_id).unwrap();
        payment_info.status = status;
        payment_info.updated_at = get_current_timestamp();
        self.save_outbound_payments(outbound);
    }

    pub(crate) fn channel_ids(&self) -> LdkHashMap<ChannelId, ChannelId> {
        self.get_channel_ids_map().channel_ids.clone()
    }

    pub(crate) fn add_channel_id(
        &self,
        former_temporary_channel_id: ChannelId,
        channel_id: ChannelId,
    ) {
        let mut channel_ids_map = self.get_channel_ids_map();
        channel_ids_map
            .channel_ids
            .insert(former_temporary_channel_id, channel_id);
        self.save_channel_ids_map(channel_ids_map);
    }

    pub(crate) fn delete_channel_id(&self, channel_id: ChannelId) {
        let mut channel_ids_map = self.get_channel_ids_map();
        if let Some(temporary_channel_id) = channel_ids_map
            .channel_ids
            .clone()
            .into_iter()
            .find_map(|(tmp_chan_id, chan_id)| {
                if chan_id == channel_id {
                    Some(tmp_chan_id)
                } else {
                    None
                }
            })
        {
            channel_ids_map.channel_ids.remove(&temporary_channel_id);
            self.save_channel_ids_map(channel_ids_map);
        }
    }

    fn save_channel_ids_map(&self, channel_ids: MutexGuard<ChannelIdsMap>) {
        self.fs_store
            .write("", "", CHANNEL_IDS_FNAME, channel_ids.encode())
            .unwrap();
    }
}

pub(crate) type ChainMonitor = chainmonitor::ChainMonitor<
    InMemorySigner,
    Arc<dyn Filter + Send + Sync>,
    Arc<DynBroadcaster>,
    Arc<DynFeeEstimator>,
    Arc<FilesystemLogger>,
    Arc<
        MonitorUpdatingPersister<
            Arc<FilesystemStore>,
            Arc<FilesystemLogger>,
            Arc<KeysManager>,
            Arc<KeysManager>,
            Arc<DynBroadcaster>,
            Arc<DynFeeEstimator>,
        >,
    >,
    Arc<KeysManager>,
>;

// the UTXO lookup is a trait object so it can be backed either by the block-sync or by the
// transaction-sync gossip verifier
pub(crate) type PeerGossipSync =
    P2PGossipSync<Arc<NetworkGraph>, Arc<dyn UtxoLookup + Send + Sync>, Arc<FilesystemLogger>>;

pub(crate) type PeerManager = LdkPeerManager<
    SocketDescriptor,
    Arc<ChannelManager>,
    Arc<PeerGossipSync>,
    Arc<OnionMessenger>,
    Arc<FilesystemLogger>,
    Arc<RgbFileTransferHandler>,
    Arc<KeysManager>,
    Arc<ChainMonitor>,
>;

pub(crate) type Scorer = ProbabilisticScorer<Arc<NetworkGraph>, Arc<FilesystemLogger>>;

pub(crate) type Router = DefaultRouter<
    Arc<NetworkGraph>,
    Arc<FilesystemLogger>,
    Arc<KeysManager>,
    Arc<RwLock<Scorer>>,
    ProbabilisticScoringFeeParameters,
    Scorer,
>;

pub(crate) type ChannelManager =
    SimpleArcChannelManager<ChainMonitor, DynBroadcaster, DynFeeEstimator, FilesystemLogger>;

impl PeerChannelGate for ChannelManager {
    fn colored_fundings_with(&self, peer: &PublicKey) -> Vec<ChannelId> {
        // unlike list_channels, this doesn't filter out unfunded channels. The acceptor learns the
        // funding outpoint from `funding_created`, which comes after the files
        self.list_channels_with_counterparty(peer)
            .iter()
            .filter(|chan| chan.is_colored && !chan.is_outbound && chan.funding_txo.is_none())
            .map(|chan| chan.channel_id)
            .collect()
    }

    fn has_channel_funded_by(&self, funding_txid: &str) -> bool {
        self.list_channels().iter().any(|chan| {
            chan.funding_txo
                .is_some_and(|txo| txo.txid.to_string() == funding_txid)
        })
    }
}

pub(crate) type NetworkGraph = gossip::NetworkGraph<Arc<FilesystemLogger>>;

pub(crate) type OnionMessenger = LdkOnionMessenger<
    Arc<KeysManager>,
    Arc<KeysManager>,
    Arc<FilesystemLogger>,
    Arc<ChannelManager>,
    Arc<DefaultMessageRouter<Arc<NetworkGraph>, Arc<FilesystemLogger>, Arc<KeysManager>>>,
    Arc<ChannelManager>,
    Arc<ChannelManager>,
    Arc<OMDomainResolver<Arc<ChannelManager>>>,
    IgnoringMessageHandler,
>;

pub(crate) type BumpTxEventHandler = BumpTransactionEventHandler<
    Arc<DynBroadcaster>,
    Arc<Wallet<Arc<RgbLibWalletWrapper>, Arc<FilesystemLogger>>>,
    Arc<KeysManager>,
    Arc<FilesystemLogger>,
>;

pub(crate) type OutputSpenderTxes = LdkHashMap<u64, bitcoin::Transaction>;

pub(crate) struct RgbOutputSpender {
    static_state: Arc<StaticState>,
    rgb_wallet_wrapper: Arc<RgbLibWalletWrapper>,
    keys_manager: Arc<KeysManager>,
    fs_store: Arc<FilesystemStore>,
    txes: Arc<Mutex<OutputSpenderTxes>>,
}

pub(crate) type OutputSweeper = ldk_sweep::OutputSweeper<
    Arc<DynBroadcaster>,
    Arc<RgbLibWalletWrapper>,
    Arc<DynFeeEstimator>,
    Arc<dyn Filter + Send + Sync>,
    Arc<FilesystemStore>,
    Arc<FilesystemLogger>,
    Arc<RgbOutputSpender>,
>;

fn find_and_update_rgb_chan_amt(ldk_data_dir: &Path, payment_hash: &PaymentHash, receiver: bool) {
    let payment_hash_str = hex_str(&payment_hash.0);
    for entry in fs::read_dir(ldk_data_dir).unwrap() {
        let file = entry.unwrap();
        let file_name = file.file_name();
        let file_name_str = file_name.to_string_lossy();
        let mut file_path_no_ext = file.path().clone();
        file_path_no_ext.set_extension("");
        let file_name_str_no_ext = file_path_no_ext.file_name().unwrap().to_string_lossy();
        if file_name_str.contains(&payment_hash_str) && file_name_str_no_ext != payment_hash_str {
            let rgb_payment_info = parse_rgb_payment_info(&file.path());
            let channel_id_str = file_name_str_no_ext.replace(&payment_hash_str, "");

            if rgb_payment_info.swap_payment && receiver != rgb_payment_info.inbound {
                continue;
            }

            let (offered, received) = if receiver {
                (0, rgb_payment_info.amount)
            } else {
                (rgb_payment_info.amount, 0)
            };
            update_rgb_channel_amount(&channel_id_str, offered, received, ldk_data_dir, false);
            break;
        }
    }
}

// Handle an rgb-lib error that happened while preparing a channel funding transaction in
// FundingGenerationReady. Returns the value to propagate from the event handler: `Err(ReplayEvent)`
// to retry the event (for transient network errors), or `Ok(())` after force-closing the channel
// (for terminal errors).
fn handle_funding_prepare_err(
    e: RgbLibError,
    channel_manager: &ChannelManager,
    temporary_channel_id: &ChannelId,
    counterparty_node_id: &PublicKey,
) -> Result<(), ReplayEvent> {
    match e {
        RgbLibError::Indexer { details }
        | RgbLibError::InvalidIndexer { details }
        | RgbLibError::Network { details } => {
            tracing::error!("Network error during channel opening: {details}");
            Err(ReplayEvent())
        }
        e => abort_funding(
            e.to_string(),
            channel_manager,
            temporary_channel_id,
            counterparty_node_id,
        ),
    }
}

// Give up on a channel funding for a reason retrying cannot fix, closing the channel rather than
// leaving the peer waiting on a funding that will never come.
fn abort_funding(
    reason: String,
    channel_manager: &ChannelManager,
    temporary_channel_id: &ChannelId,
    counterparty_node_id: &PublicKey,
) -> Result<(), ReplayEvent> {
    tracing::error!("Cannot open channel: {reason}");
    if let Err(close_err) = channel_manager.force_close_broadcasting_latest_txn(
        temporary_channel_id,
        counterparty_node_id,
        reason,
    ) {
        tracing::error!(
            "Failed to abort funding by force-closing the channel {temporary_channel_id} after error: {close_err:?}"
        );
    }
    Ok(())
}

async fn handle_open_chan_fail(
    channel_id: &ChannelId,
    static_state: &StaticState,
    unlocked_state: Arc<UnlockedAppState>,
) {
    tracing::info!("Handling open channel failure for channel {channel_id}");
    let pending_funding_path = static_state
        .ldk_data_dir
        .join(format!("pending_funding_{}", channel_id.0.as_hex()));
    if let Some((rgb_info, _)) =
        get_rgb_channel_info_optional(channel_id, &PathBuf::from(&static_state.ldk_data_dir), true)
    {
        if let Some(batch_transfer_idx) = rgb_info.batch_transfer_idx {
            let unlocked_state_copy = unlocked_state.clone();
            let failed = tokio::task::spawn_blocking(move || {
                unlocked_state_copy.rgb_fail_transfers(Some(batch_transfer_idx), false, true)
            })
            .await
            .unwrap();
            match failed {
                Ok(changed) => {
                    tracing::info!(
                        "RGB transfer batch_transfer_idx={} for channel {}: {}",
                        batch_transfer_idx,
                        channel_id,
                        if changed {
                            "failed successfully"
                        } else {
                            "no change needed"
                        }
                    );
                }
                Err(e) => {
                    tracing::error!(
                        "Error failing RGB transfer batch_transfer_idx={} for channel {}: {:?}",
                        batch_transfer_idx,
                        channel_id,
                        e
                    );
                }
            }
        }
    } else if pending_funding_path.exists() {
        let funding_txid = fs::read_to_string(&pending_funding_path).unwrap();
        let unlocked_state_copy = unlocked_state.clone();
        let txid_copy = funding_txid.clone();
        let result = tokio::task::spawn_blocking(move || {
            unlocked_state_copy.rgb_abort_pending_vanilla_tx(txid_copy)
        })
        .await
        .unwrap();
        match result {
            Ok(()) => {
                tracing::info!(
                    "Aborted pending vanilla tx {} for channel {}",
                    funding_txid,
                    channel_id
                );
            }
            Err(e) => {
                tracing::error!(
                    "Error aborting pending vanilla tx {} for channel {}: {:?}",
                    funding_txid,
                    channel_id,
                    e
                );
            }
        }
    }
    if pending_funding_path.exists() {
        fs::remove_file(&pending_funding_path).unwrap();
    }
    unlocked_state.delete_channel_id(*channel_id);
}

async fn handle_ldk_events(
    event: Event,
    unlocked_state: Arc<UnlockedAppState>,
    static_state: Arc<StaticState>,
) -> Result<(), ReplayEvent> {
    match event {
        Event::FundingGenerationReady {
            temporary_channel_id,
            counterparty_node_id,
            channel_value_satoshis,
            output_script,
            ..
        } => {
            let addr = WitnessProgram::from_scriptpubkey(
                output_script.as_bytes(),
                match static_state.network {
                    BitcoinNetwork::Mainnet => bitcoin_bech32::constants::Network::Bitcoin,
                    BitcoinNetwork::Testnet | BitcoinNetwork::Testnet4 => {
                        bitcoin_bech32::constants::Network::Testnet
                    }
                    BitcoinNetwork::Regtest => bitcoin_bech32::constants::Network::Regtest,
                    BitcoinNetwork::Signet | BitcoinNetwork::SignetCustom => {
                        bitcoin_bech32::constants::Network::Signet
                    }
                },
            )
            .expect("Lightning funding tx should always be to a SegWit output");
            let script_buf = ScriptBuf::from_bytes(addr.to_scriptpubkey());

            let is_colored = is_channel_rgb(
                &temporary_channel_id,
                &PathBuf::from(&static_state.ldk_data_dir),
            );

            // Test-only: leave this colored channel unfunded
            #[cfg(test)]
            if is_colored
                && node_override_matches(
                    &LEAVE_COLORED_OPEN_UNFUNDED_ON_NODE,
                    unlocked_state.channel_manager.get_our_node_id(),
                )
            {
                return Ok(());
            }

            let (unsigned_psbt, asset_id) = if is_colored {
                let (rgb_info, _) = get_rgb_channel_info_pending(
                    &temporary_channel_id,
                    &PathBuf::from(&static_state.ldk_data_dir),
                );

                let channel_rgb_amount = rgb_info.local_rgb_amount + rgb_info.remote_rgb_amount;
                let asset_id = rgb_info.contract_id.to_string();
                let assignment = match rgb_info.schema {
                    AssetSchema::Nia | AssetSchema::Cfa | AssetSchema::Ifa | AssetSchema::Bfa => {
                        Assignment::Fungible(channel_rgb_amount)
                    }
                    AssetSchema::Uda => Assignment::NonFungible,
                };
                #[cfg(test)]
                let assignment = if node_override_matches(
                    &FORCE_FUNDING_INFLATION_RIGHT_ON_NODE,
                    unlocked_state.channel_manager.get_our_node_id(),
                ) {
                    Assignment::InflationRight(channel_rgb_amount)
                } else {
                    assignment
                };

                let recipient_id =
                    recipient_id_from_script_buf(script_buf.clone(), static_state.network);

                #[allow(unused_mut)]
                let mut recipient_map = map! {
                    asset_id.clone() => vec![Recipient {
                        recipient_id: recipient_id.clone(),
                        witness_data: Some(WitnessData {
                            amount_sat: channel_value_satoshis,
                            blinding: Some(STATIC_BLINDING),
                        }),
                        assignment,
                        transport_endpoints: vec![],
                        public_key: None,
                        encryption: Encryption::Unsupported,
                        expiration_timestamp: None,
                }]};

                // Test-only: seal a full channel's worth of assets to our own address at vout 1,
                // with the static blinding the acceptor validates against, and leave only a token
                // unit on the real 2-of-2 funding output at vout 2. The acceptor hardcodes
                // funding_vout = 1, so it reads the assets off this output of ours and accepts the
                // channel, even though its funding output (vout 2) holds none of them. Pairs with
                // SKIP_COMMITMENT_COLORING_FOR_DIR, which keeps our own (dishonest) node from
                // panicking when it colors a commitment spending the near-empty funding output.
                #[cfg(test)]
                if node_override_matches(
                    &DIVERT_COLORED_FUNDING_ASSETS_ON_NODE,
                    unlocked_state.channel_manager.get_our_node_id(),
                ) {
                    let unlocked_state_copy = unlocked_state.clone();
                    let own_address = tokio::task::spawn_blocking(move || {
                        unlocked_state_copy.rgb_get_address().unwrap()
                    })
                    .await
                    .unwrap();
                    let own_script_buf = bitcoin::Address::from_str(&own_address)
                        .unwrap()
                        .assume_checked()
                        .script_pubkey();
                    recipient_map = map! {
                        asset_id.clone() => vec![
                            Recipient {
                                recipient_id: recipient_id_from_script_buf(
                                    own_script_buf,
                                    static_state.network,
                                ),
                                witness_data: Some(WitnessData {
                                    amount_sat: 1000,
                                    blinding: Some(STATIC_BLINDING),
                                }),
                                assignment: Assignment::Fungible(channel_rgb_amount),
                                transport_endpoints: vec![],
                                public_key: None,
                                encryption: Encryption::Unsupported,
                                expiration_timestamp: None,
                            },
                            Recipient {
                                recipient_id: recipient_id.clone(),
                                witness_data: Some(WitnessData {
                                    amount_sat: channel_value_satoshis,
                                    blinding: None,
                                }),
                                assignment: Assignment::Fungible(1),
                                transport_endpoints: vec![],
                                public_key: None,
                                encryption: Encryption::Unsupported,
                                expiration_timestamp: None,
                            },
                        ]
                    };
                }

                let unlocked_state_copy = unlocked_state.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let res = unlocked_state_copy.rgb_send_begin(
                        recipient_map,
                        true,
                        FEE_RATE,
                        MIN_CHANNEL_CONFIRMATIONS,
                        get_current_timestamp() + RGB_TRANSFER_CHAN_EXPIRATION_SECS,
                        None,
                        false,
                    )?;
                    let fascia_path = res
                        .details
                        .fascia_path
                        .expect("a send begin that isn't a dry run saves the fascia");
                    let fascia = load_fascia(Path::new(&fascia_path))?;
                    unlocked_state_copy.rgb_consume_fascia(fascia, None)?;
                    unlocked_state_copy.rgb_create_consignments(res.psbt.clone())?;
                    Ok((res.psbt, res.batch_transfer_idx))
                })
                .await
                .unwrap();
                match res {
                    Err(e) => {
                        return handle_funding_prepare_err(
                            e,
                            &unlocked_state.channel_manager,
                            &temporary_channel_id,
                            &counterparty_node_id,
                        );
                    }
                    Ok((unsigned_psbt, batch_transfer_idx)) => {
                        if let Some((mut rgb_info, info_path)) = get_rgb_channel_info_optional(
                            &temporary_channel_id,
                            &PathBuf::from(&static_state.ldk_data_dir),
                            true,
                        ) {
                            rgb_info.batch_transfer_idx = batch_transfer_idx;
                            write_rgb_channel_info(&info_path, &rgb_info);
                        }
                        (unsigned_psbt, Some(asset_id))
                    }
                }
            } else {
                let unlocked_state_copy = unlocked_state.clone();
                let btc_address = addr.to_address();
                let res = tokio::task::spawn_blocking(move || {
                    unlocked_state_copy.rgb_send_btc_begin(
                        btc_address,
                        channel_value_satoshis,
                        FEE_RATE,
                        false,
                    )
                })
                .await
                .unwrap();
                match res {
                    Err(e) => {
                        return handle_funding_prepare_err(
                            e,
                            &unlocked_state.channel_manager,
                            &temporary_channel_id,
                            &counterparty_node_id,
                        );
                    }
                    Ok(unsigned_psbt) => (unsigned_psbt, None),
                }
            };

            let signed_psbt = unlocked_state.rgb_sign_psbt(unsigned_psbt).unwrap();
            let psbt = Psbt::from_str(&signed_psbt).unwrap();

            let funding_tx = psbt.clone().extract_tx().unwrap();
            let funding_txid = funding_tx.compute_txid();
            let funding_txid_str = funding_txid.to_string();
            tracing::info!("Funding TXID: {funding_txid_str}");

            // persist the funding TXID keyed by the final channel ID so handle_open_chan_fail can
            // find it
            let funding_output_index = funding_tx
                .output
                .iter()
                .position(|o| o.script_pubkey == script_buf)
                .expect("funding TX must contain the expected output script")
                as u16;
            let final_channel_id = ChannelId::v1_from_funding_txid(
                bitcoin::hashes::Hash::as_byte_array(&funding_txid),
                funding_output_index,
            );
            let pending_funding_path = static_state
                .ldk_data_dir
                .join(format!("pending_funding_{}", final_channel_id.0.as_hex()));
            fs::write(&pending_funding_path, &funding_txid_str).unwrap();

            let psbt_path = static_state
                .ldk_data_dir
                .join(format!("psbt_{funding_txid_str}"));
            fs::write(psbt_path, psbt.to_string()).unwrap();

            if let Some(asset_id) = asset_id {
                let unlocked_state_copy = unlocked_state.clone();
                let witness_id = funding_txid_str.clone();
                tokio::task::spawn_blocking(move || {
                    unlocked_state_copy
                        .rgb_upsert_witness(
                            RgbTxid::from_str(&witness_id).unwrap(),
                            WitnessOrd::Tentative,
                        )
                        .unwrap()
                })
                .await
                .unwrap();

                // send the consignment to the channel counterparty over the encrypted p2p link
                let consignment_path =
                    unlocked_state.rgb_get_send_consignment_path(&asset_id, &funding_txid_str);
                let consignment_bytes = fs::read(&consignment_path)
                    .expect("consignment we just generated must be readable");
                if unlocked_state
                    .rgb_file_transfer_handler
                    .queue_consignment(
                        counterparty_node_id,
                        temporary_channel_id,
                        funding_txid_str.clone(),
                        consignment_bytes,
                    )
                    .is_err()
                {
                    return abort_funding(
                        s!("consignment is too large to send over p2p"),
                        &unlocked_state.channel_manager,
                        &temporary_channel_id,
                        &counterparty_node_id,
                    );
                }

                // send the asset's media files over the same p2p link
                let (rgb_info, _) = get_rgb_channel_info_pending(
                    &temporary_channel_id,
                    &PathBuf::from(&static_state.ldk_data_dir),
                );
                #[cfg(test)]
                let withhold_media = node_override_matches(
                    &WITHHOLD_FUNDING_MEDIA_ON_NODE,
                    unlocked_state.channel_manager.get_our_node_id(),
                );
                #[cfg(not(test))]
                let withhold_media = false;
                if rgb_info.counterparty_knows_asset {
                    tracing::info!(
                        "counterparty already knows asset {asset_id}, not sending its media"
                    );
                } else if withhold_media {
                    tracing::info!("withholding the media of asset {asset_id}");
                } else {
                    let unlocked_state_copy = unlocked_state.clone();
                    let medias = match tokio::task::spawn_blocking(move || {
                        unlocked_state_copy.rgb_list_asset_media(asset_id)
                    })
                    .await
                    .unwrap()
                    {
                        Ok(medias) => medias,
                        Err(e) => {
                            return handle_funding_prepare_err(
                                e,
                                &unlocked_state.channel_manager,
                                &temporary_channel_id,
                                &counterparty_node_id,
                            );
                        }
                    };
                    for media in medias {
                        let media_bytes = fs::read(&media.file_path)
                            .expect("media file known to the wallet must be readable");
                        if unlocked_state
                            .rgb_file_transfer_handler
                            .queue_media(
                                counterparty_node_id,
                                temporary_channel_id,
                                funding_txid_str.clone(),
                                media.digest,
                                media_bytes,
                            )
                            .is_err()
                        {
                            return abort_funding(
                                s!("asset media is too large to send over p2p"),
                                &unlocked_state.channel_manager,
                                &temporary_channel_id,
                                &counterparty_node_id,
                            );
                        }
                    }
                }

                unlocked_state.peer_manager.process_events();
            }

            // Test-only: send a junk consignment for this vanilla channel. It names a colored
            // channel we left unfunded to the same peer if there is one, as only those pass the
            // receiver's gate
            #[cfg(test)]
            if !is_colored
                && node_override_matches(
                    &INJECT_FAKE_CONSIGNMENT_ON_VANILLA_OPEN_ON_NODE,
                    unlocked_state.channel_manager.get_our_node_id(),
                )
            {
                let named_channel_id = unlocked_state
                    .channel_manager
                    .list_channels_with_counterparty(&counterparty_node_id)
                    .iter()
                    .find(|chan| chan.is_colored && chan.is_outbound && chan.funding_txo.is_none())
                    .map_or(temporary_channel_id, |chan| chan.channel_id);
                unlocked_state
                    .rgb_file_transfer_handler
                    .queue_consignment(
                        counterparty_node_id,
                        named_channel_id,
                        funding_txid_str.clone(),
                        b"this is not an RGB consignment, it is attacker-controlled junk".to_vec(),
                    )
                    .expect("queue junk consignment");
                unlocked_state.peer_manager.process_events();
            }

            let channel_manager_copy = unlocked_state.channel_manager.clone();

            // Give the funding transaction back to LDK for opening the channel.
            if channel_manager_copy
                .funding_transaction_generated(
                    temporary_channel_id,
                    counterparty_node_id,
                    funding_tx,
                )
                .is_err()
            {
                tracing::error!(
                        "ERROR: Channel went away before we could fund it. The peer disconnected or refused the channel.");
                handle_open_chan_fail(&final_channel_id, &static_state, unlocked_state.clone())
                    .await;
            }
        }
        Event::FundingTxBroadcastSafe { .. } => {
            // We don't use the manual broadcasting feature, so this event should never be seen.
        }
        Event::PaymentClaimable {
            payment_hash,
            purpose,
            amount_msat,
            receiver_node_id: _,
            claim_deadline: _,
            onion_fields: _,
            counterparty_skimmed_fee_msat: _,
            receiving_channel_ids: _,
            payment_id: _,
        } => {
            tracing::info!(
                "EVENT: received payment from payment hash {} of {} millisatoshis",
                payment_hash,
                amount_msat,
            );
            #[cfg(test)]
            if node_override_matches(
                &HOLD_PAYMENT_CLAIMABLE_ON_NODE,
                unlocked_state.channel_manager.get_our_node_id(),
            ) {
                tracing::info!("TEST: holding PaymentClaimable for {}", payment_hash);
                HELD_PAYMENT_CLAIMABLE_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return Ok(());
            }
            #[cfg(test)]
            {
                let our_node_id = unlocked_state.channel_manager.get_our_node_id();
                if node_override_matches(&DEFER_PAYMENT_CLAIMABLE_ON_NODE, our_node_id) {
                    tracing::info!("TEST: deferring PaymentClaimable for {}", payment_hash);
                    PAYMENT_CLAIMABLE_DEFERRED.store(true, Ordering::SeqCst);
                    let deferred_at = Instant::now();
                    while node_override_matches(&DEFER_PAYMENT_CLAIMABLE_ON_NODE, our_node_id) {
                        if deferred_at.elapsed() > MAX_PAYMENT_DEFERRAL {
                            panic!(
                                "TEST: PaymentClaimable for {payment_hash} deferred for too long"
                            )
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    tracing::info!("TEST: resuming PaymentClaimable for {}", payment_hash);
                }
            }
            let payment_preimage = match purpose {
                PaymentPurpose::Bolt11InvoicePayment {
                    payment_preimage, ..
                } => payment_preimage,
                PaymentPurpose::Bolt12OfferPayment {
                    payment_preimage, ..
                } => payment_preimage,
                PaymentPurpose::Bolt12RefundPayment {
                    payment_preimage, ..
                } => payment_preimage,
                PaymentPurpose::SpontaneousPayment(preimage) => Some(preimage),
            };
            unlocked_state
                .channel_manager
                .claim_funds(payment_preimage.unwrap());
        }
        Event::PaymentClaimed {
            payment_hash,
            purpose,
            amount_msat,
            receiver_node_id,
            htlcs: _,
            sender_intended_total_msat: _,
            onion_fields: _,
            payment_id: _,
        } => {
            tracing::info!(
                "EVENT: claimed payment from payment hash {} of {} millisatoshis",
                payment_hash,
                amount_msat,
            );
            let (payment_preimage, payment_secret) = match purpose {
                PaymentPurpose::Bolt11InvoicePayment {
                    payment_preimage,
                    payment_secret,
                    ..
                } => (payment_preimage, Some(payment_secret)),
                PaymentPurpose::Bolt12OfferPayment {
                    payment_preimage,
                    payment_secret,
                    ..
                } => (payment_preimage, Some(payment_secret)),
                PaymentPurpose::Bolt12RefundPayment {
                    payment_preimage,
                    payment_secret,
                    ..
                } => (payment_preimage, Some(payment_secret)),
                PaymentPurpose::SpontaneousPayment(preimage) => (Some(preimage), None),
            };

            // check if already claimed
            let is_maker_swap = unlocked_state.is_maker_swap(&payment_hash);
            if is_maker_swap {
                if let Some(swap) = unlocked_state.maker_swaps().get(&payment_hash) {
                    if swap.status == SwapStatus::Succeeded {
                        tracing::info!("EVENT: payment already claimed, skipping");
                        return Ok(());
                    }
                }
            } else if let Some(payment) = unlocked_state
                .get_inbound_payments()
                .payments
                .get(&payment_hash)
            {
                if payment.status == HTLCStatus::Succeeded {
                    tracing::info!("EVENT: payment already claimed, skipping");
                    return Ok(());
                }
            }

            find_and_update_rgb_chan_amt(&static_state.ldk_data_dir, &payment_hash, true);
            if is_maker_swap {
                unlocked_state.update_maker_swap_status(&payment_hash, SwapStatus::Succeeded);
            } else {
                unlocked_state.upsert_inbound_payment(
                    payment_hash,
                    HTLCStatus::Succeeded,
                    payment_preimage,
                    payment_secret,
                    Some(amount_msat),
                    receiver_node_id.unwrap(),
                );
            }
        }
        Event::PaymentSent {
            payment_preimage,
            payment_hash,
            fee_paid_msat,
            payment_id,
            ..
        } => {
            find_and_update_rgb_chan_amt(&static_state.ldk_data_dir, &payment_hash, false);

            if unlocked_state.is_maker_swap(&payment_hash) {
                tracing::info!(
                    "EVENT: successfully swapped payment with hash {} and preimage {}",
                    payment_hash,
                    payment_preimage
                );
                unlocked_state.update_maker_swap_status(&payment_hash, SwapStatus::Succeeded);
            } else {
                let payment = unlocked_state.update_outbound_payment(
                    payment_id.unwrap(),
                    HTLCStatus::Succeeded,
                    Some(payment_preimage),
                );
                tracing::info!(
                    "EVENT: successfully sent payment of {:?} millisatoshis{} from \
                            payment hash {} with preimage {}",
                    payment.amt_msat,
                    if let Some(fee) = fee_paid_msat {
                        format!(" (fee {fee} msat)")
                    } else {
                        "".to_string()
                    },
                    payment_hash,
                    payment_preimage
                );
            }
        }
        Event::OpenChannelRequest {
            ref temporary_channel_id,
            ref counterparty_node_id,
            ..
        } => {
            #[cfg(test)]
            if node_override_matches(
                &IGNORE_INBOUND_CHANNELS_ON_NODE,
                unlocked_state.channel_manager.get_our_node_id(),
            ) {
                tracing::info!(
                    "TEST: ignoring inbound channel {} from {}",
                    temporary_channel_id,
                    hex_str(&counterparty_node_id.serialize()),
                );
                return Ok(());
            }
            let mut random_bytes = [0u8; 16];
            random_bytes
                .copy_from_slice(&unlocked_state.keys_manager.get_secure_random_bytes()[..16]);
            let user_channel_id = u128::from_be_bytes(random_bytes);
            let res = unlocked_state.channel_manager.accept_inbound_channel(
                temporary_channel_id,
                counterparty_node_id,
                user_channel_id,
                None,
            );

            if let Err(e) = res {
                tracing::error!(
                    "EVENT: Failed to accept inbound channel ({}) from {}: {:?}",
                    temporary_channel_id,
                    hex_str(&counterparty_node_id.serialize()),
                    e,
                );
            } else {
                tracing::info!(
                    "EVENT: Accepted inbound channel ({}) from {}",
                    temporary_channel_id,
                    hex_str(&counterparty_node_id.serialize()),
                );
            }
        }
        Event::PaymentPathSuccessful { .. } => {}
        Event::PaymentPathFailed { .. } => {}
        Event::ProbeSuccessful { .. } => {}
        Event::ProbeFailed { .. } => {}
        Event::PaymentFailed {
            payment_hash,
            reason,
            payment_id,
            ..
        } => {
            if let Some(hash) = payment_hash {
                tracing::error!(
                    "EVENT: Failed to send payment to payment ID {}, payment hash {}: {:?}",
                    payment_id,
                    hash,
                    if let Some(r) = reason {
                        r
                    } else {
                        PaymentFailureReason::RetriesExhausted
                    }
                );
                if unlocked_state.is_maker_swap(&hash) {
                    unlocked_state.update_maker_swap_status(&hash, SwapStatus::Failed);
                } else {
                    unlocked_state.update_outbound_payment_status(payment_id, HTLCStatus::Failed);
                }
            } else {
                tracing::error!(
                    "EVENT: Failed fetch invoice for payment ID {}: {:?}",
                    payment_id,
                    if let Some(r) = reason {
                        r
                    } else {
                        PaymentFailureReason::RetriesExhausted
                    }
                );
                unlocked_state.update_outbound_payment_status(payment_id, HTLCStatus::Failed);
            }
        }
        Event::InvoiceReceived { .. } => {
            // We don't use the manual invoice payment logic, so this event should never be seen.
        }
        Event::PaymentForwarded {
            prev_channel_id,
            next_channel_id,
            total_fee_earned_msat,
            claim_from_onchain_tx,
            outbound_amount_forwarded_msat,
            skimmed_fee_msat: _,
            prev_user_channel_id: _,
            next_user_channel_id: _,
            prev_node_id: _,
            next_node_id: _,
            outbound_amount_forwarded_rgb,
            inbound_amount_forwarded_rgb,
            payment_hash,
        } => {
            let prev_channel_id_str = prev_channel_id.expect("prev_channel_id").to_string();
            let next_channel_id_str = next_channel_id.expect("next_channel_id").to_string();

            if let Some(outbound_amount_forwarded_rgb) = outbound_amount_forwarded_rgb {
                update_rgb_channel_amount(
                    &next_channel_id_str,
                    outbound_amount_forwarded_rgb,
                    0,
                    &static_state.ldk_data_dir,
                    false,
                );
            }
            if let Some(inbound_amount_forwarded_rgb) = inbound_amount_forwarded_rgb {
                update_rgb_channel_amount(
                    &prev_channel_id_str,
                    0,
                    inbound_amount_forwarded_rgb,
                    &static_state.ldk_data_dir,
                    false,
                );
            }

            if unlocked_state.is_taker_swap(&payment_hash) {
                unlocked_state.update_taker_swap_status(&payment_hash, SwapStatus::Succeeded);
            }

            let read_only_network_graph = unlocked_state.network_graph.read_only();
            let nodes = read_only_network_graph.nodes();
            let channels = unlocked_state.channel_manager.list_channels();

            let node_str = |channel_id: &Option<ChannelId>| match channel_id {
                None => String::new(),
                Some(channel_id) => match channels.iter().find(|c| c.channel_id == *channel_id) {
                    None => String::new(),
                    Some(channel) => {
                        match nodes.get(&NodeId::from_pubkey(&channel.counterparty.node_id)) {
                            None => "private node".to_string(),
                            Some(node) => match &node.announcement_info {
                                None => "unnamed node".to_string(),
                                Some(announcement) => {
                                    format!("node {}", announcement.alias())
                                }
                            },
                        }
                    }
                },
            };
            let channel_str = |channel_id: &Option<ChannelId>| {
                channel_id
                    .map(|channel_id| format!(" with channel {channel_id}"))
                    .unwrap_or_default()
            };
            let from_prev_str = format!(
                " from {}{}",
                node_str(&prev_channel_id),
                channel_str(&prev_channel_id)
            );
            let to_next_str = format!(
                " to {}{}",
                node_str(&next_channel_id),
                channel_str(&next_channel_id)
            );

            let from_onchain_str = if claim_from_onchain_tx {
                "from onchain downstream claim"
            } else {
                "from HTLC fulfill message"
            };
            let amt_args = if let Some(v) = outbound_amount_forwarded_msat {
                format!("{v}")
            } else {
                "?".to_string()
            };
            if let Some(fee_earned) = total_fee_earned_msat {
                tracing::info!(
                    "EVENT: Forwarded payment for {} msat{}{}, earning {} msat {}",
                    amt_args,
                    from_prev_str,
                    to_next_str,
                    fee_earned,
                    from_onchain_str
                );
            } else {
                tracing::info!(
                    "EVENT: Forwarded payment for {} msat{}{}, claiming onchain {}",
                    amt_args,
                    from_prev_str,
                    to_next_str,
                    from_onchain_str
                );
            }
        }
        Event::HTLCHandlingFailed { .. } => {}
        Event::SpendableOutputs {
            outputs,
            channel_id,
        } => {
            tracing::info!("EVENT: tracking {} spendable outputs", outputs.len(),);

            unlocked_state
                .output_sweeper
                .track_spendable_outputs(outputs, channel_id, false, None)
                .await
                .unwrap();
        }
        Event::ChannelPending {
            channel_id,
            counterparty_node_id,
            funding_txo,
            former_temporary_channel_id,
            ..
        } => {
            tracing::info!(
                "EVENT: Channel {} with peer {} is pending awaiting funding lock-in!",
                channel_id,
                hex_str(&counterparty_node_id.serialize()),
            );

            unlocked_state.add_channel_id(former_temporary_channel_id.unwrap(), channel_id);

            let funding_txid = funding_txo.txid.to_string();
            let psbt_path = static_state
                .ldk_data_dir
                .join(format!("psbt_{funding_txid}"));

            if psbt_path.exists() {
                let psbt_str = fs::read_to_string(psbt_path).unwrap();

                let state_copy = unlocked_state.clone();
                let psbt_str_copy = psbt_str.clone();

                let is_chan_colored =
                    is_channel_rgb(&channel_id, &PathBuf::from(&static_state.ldk_data_dir));
                tracing::info!("Initiator of the channel (colored: {})", is_chan_colored);

                let _txid = tokio::task::spawn_blocking(move || {
                    if is_chan_colored {
                        // the consignment was already sent to the peer over p2p at funding time, so
                        // only perform the local DB bookkeeping here
                        state_copy
                            .rgb_send_end_db_update_only(psbt_str_copy)
                            .map(|r| r.txid)
                    } else {
                        state_copy.rgb_send_btc_end(psbt_str_copy)
                    }
                })
                .await
                .unwrap()
                .map_err(|e| {
                    tracing::error!("Error completing channel opening: {e:?}");
                    ReplayEvent()
                })?;

                let pending_funding_path = static_state
                    .ldk_data_dir
                    .join(format!("pending_funding_{}", channel_id.0.as_hex()));
                fs::remove_file(&pending_funding_path).unwrap();
            } else {
                // acceptor
                if !is_channel_rgb(&channel_id, &static_state.ldk_data_dir) {
                    // vanilla channel: nothing validated what a peer may have staged for this
                    // funding, so it must not be loaded
                    unlocked_state
                        .rgb_file_transfer_handler
                        .discard_staged_funding(&funding_txid);
                    return Ok(());
                }
                let consignment_path = static_state
                    .ldk_data_dir
                    .join(format!("consignment_{funding_txid}"));
                if !consignment_path.exists() {
                    return Ok(());
                }
                let consignment =
                    RgbTransfer::load_file(consignment_path).expect("successful consignment load");

                match unlocked_state.rgb_save_new_asset(consignment, funding_txid.clone()) {
                    Ok(_) => {}
                    Err(e) if e.to_string().contains("UNIQUE constraint failed") => {}
                    Err(e) => panic!("Failed saving asset: {e}"),
                }

                // the consignment record can stop counting against the node-wide pending-consignment cap
                unlocked_state
                    .rgb_file_transfer_handler
                    .forget_staged_funding(&funding_txid);
            }
        }
        Event::ChannelReady {
            ref channel_id,
            user_channel_id: _,
            ref counterparty_node_id,
            funding_txo: _,
            channel_type: _,
        } => {
            tracing::info!(
                "EVENT: Channel {} with peer {} is ready to be used!",
                channel_id,
                hex_str(&counterparty_node_id.serialize()),
            );

            tokio::task::spawn_blocking(move || {
                unlocked_state.rgb_refresh(None, vec![], false).unwrap();
                unlocked_state.rgb_refresh(None, vec![], true).unwrap()
            })
            .await
            .unwrap();
        }
        Event::ChannelClosed {
            channel_id,
            reason,
            user_channel_id: _,
            counterparty_node_id,
            channel_capacity_sats: _,
            channel_funding_txo,
            last_local_balance_msat: _,
        } => {
            tracing::info!(
                "EVENT: Channel {} with counterparty {} closed due to: {:?}",
                channel_id,
                counterparty_node_id
                    .map(|id| format!("{id}"))
                    .unwrap_or("".to_owned()),
                reason
            );

            // we can remove the funding consignment since the channel has been closed
            if let Some(funding_txo) = channel_funding_txo {
                let funding_txid = funding_txo.txid.to_string();
                let consignment_path = static_state
                    .ldk_data_dir
                    .join(format!("consignment_{funding_txid}"));
                match fs::remove_file(&consignment_path) {
                    Ok(()) => tracing::debug!(
                        "Removed funding consignment for closed channel {}",
                        channel_id
                    ),
                    // absent for vanilla channels, and on the channel initiator
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => tracing::warn!(
                        "Failed to remove funding consignment for closed channel {}: {e}",
                        channel_id
                    ),
                }
                // drop the in-memory record too, so it stops counting against the node-wide cap
                unlocked_state
                    .rgb_file_transfer_handler
                    .forget_staged_funding(&funding_txid);
            } else if let Some(counterparty_node_id) = counterparty_node_id {
                // closed before we learned its funding, so free whatever the peer staged for it
                unlocked_state
                    .rgb_file_transfer_handler
                    .release_stale_stagings(&counterparty_node_id);
            }

            // the ChannelClosed event gets fired also after node crashes/restarts, so it's better
            // to handle the failure here (regardless what the DiscardFunding event documents)
            handle_open_chan_fail(&channel_id, &static_state, unlocked_state.clone()).await;
        }
        Event::DiscardFunding { channel_id, .. } => {
            tracing::info!(
                "EVENT: Discarded funding for channel with ID {}",
                channel_id
            );

            // this will probably do nothing, since the ChannelClosed event will be triggered
            // before, but in case of splicing this should be the correct place to handle the
            // failure
            handle_open_chan_fail(&channel_id, &static_state, unlocked_state.clone()).await;
        }
        Event::HTLCIntercepted {
            is_swap,
            payment_hash,
            intercept_id,
            inbound_amount_msat,
            expected_outbound_amount_msat,
            inbound_rgb_amount,
            expected_outbound_rgb_payment,
            requested_next_hop_scid,
            prev_outbound_scid_alias,
        } => {
            if !is_swap {
                tracing::warn!("Intercepted an HTLC that's not related to a swap");
                unlocked_state
                    .channel_manager
                    .fail_intercepted_htlc(intercept_id)
                    .unwrap();
                return Ok(());
            }

            let get_rgb_info = |channel_id| {
                get_rgb_channel_info_optional(
                    channel_id,
                    &PathBuf::from(&static_state.ldk_data_dir),
                    true,
                )
                .map(|(rgb_info, _)| {
                    (
                        rgb_info.contract_id,
                        rgb_info.local_rgb_amount,
                        rgb_info.remote_rgb_amount,
                    )
                })
            };

            let inbound_channel = unlocked_state
                .channel_manager
                .list_channels()
                .into_iter()
                .find(|details| details.outbound_scid_alias == Some(prev_outbound_scid_alias))
                .expect("Should always be a valid channel");
            let outbound_channel = unlocked_state
                .channel_manager
                .list_channels()
                .into_iter()
                .find(|details| details.short_channel_id == Some(requested_next_hop_scid))
                .expect("Should always be a valid channel");

            let inbound_rgb_info = get_rgb_info(&inbound_channel.channel_id);
            let outbound_rgb_info = get_rgb_info(&outbound_channel.channel_id);

            tracing::debug!("EVENT: Requested swap with params inbound_msat={} outbound_msat={} inbound_rgb={:?} outbound_rgb={:?} inbound_contract_id={:?}, outbound_contract_id={:?}", inbound_amount_msat, expected_outbound_amount_msat, inbound_rgb_amount, expected_outbound_rgb_payment.map(|(_, a)| a), inbound_rgb_info.map(|i| i.0), expected_outbound_rgb_payment.map(|(c, _)| c));

            let swaps_lock = unlocked_state.taker_swaps.lock().unwrap();
            let whitelist_swap = match swaps_lock.swaps.get(&payment_hash) {
                None => {
                    tracing::error!("ERROR: rejecting non-whitelisted swap");
                    unlocked_state
                        .channel_manager
                        .fail_intercepted_htlc(intercept_id)
                        .unwrap();
                    return Ok(());
                }
                Some(x) => x,
            };

            let mut fail = false;
            if whitelist_swap.swap_info.is_from_btc() {
                let net_msat_diff = expected_outbound_amount_msat.checked_sub(inbound_amount_msat);

                if inbound_rgb_amount != Some(whitelist_swap.swap_info.qty_to)
                    || inbound_rgb_info.map(|x| x.0) != whitelist_swap.swap_info.to_asset
                    || net_msat_diff != Some(whitelist_swap.swap_info.qty_from)
                {
                    fail = true;
                }
            } else if whitelist_swap.swap_info.is_to_btc() {
                let net_msat_diff =
                    inbound_amount_msat.saturating_sub(expected_outbound_amount_msat);

                if expected_outbound_rgb_payment.map(|(_, a)| a)
                    != Some(whitelist_swap.swap_info.qty_from)
                    || outbound_rgb_info.map(|x| x.0) != whitelist_swap.swap_info.from_asset
                    || net_msat_diff != whitelist_swap.swap_info.qty_to
                {
                    fail = true;
                }
            } else {
                let net_msat_diff = inbound_amount_msat.checked_sub(expected_outbound_amount_msat);

                if net_msat_diff != Some(0)
                    || expected_outbound_rgb_payment.map(|(_, a)| a)
                        != Some(whitelist_swap.swap_info.qty_from)
                    || outbound_rgb_info.map(|x| x.0) != whitelist_swap.swap_info.from_asset
                    || inbound_rgb_amount != Some(whitelist_swap.swap_info.qty_to)
                    || inbound_rgb_info.map(|x| x.0) != whitelist_swap.swap_info.to_asset
                {
                    fail = true;
                }
            }

            drop(swaps_lock);

            if fail {
                tracing::error!("ERROR: swap doesn't match the whitelisted info, rejecting it");
                unlocked_state.update_taker_swap_status(&payment_hash, SwapStatus::Failed);
                unlocked_state
                    .channel_manager
                    .fail_intercepted_htlc(intercept_id)
                    .unwrap();
                return Ok(());
            }

            tracing::debug!("Swap is whitelisted, forwarding the htlc...");
            unlocked_state.update_taker_swap_status(&payment_hash, SwapStatus::Pending);

            let outbound_rgb_payment = expected_outbound_rgb_payment;
            #[cfg(test)]
            let outbound_rgb_payment = {
                let mut outbound_rgb_payment = outbound_rgb_payment;
                if FORCE_NEXT_INTERCEPTED_SWAP_RGB_FORWARD_FAILURE.swap(false, Ordering::SeqCst) {
                    if let (Some((contract_id, _)), Some((_, local_rgb_amount, _))) =
                        (outbound_rgb_payment, outbound_rgb_info)
                    {
                        outbound_rgb_payment = Some((
                            contract_id,
                            local_rgb_amount.saturating_add(TEST_RGB_FORWARD_FAILURE_EXCESS_AMOUNT),
                        ));
                    }
                }
                outbound_rgb_payment
            };

            unlocked_state
                .channel_manager
                .forward_intercepted_htlc(
                    intercept_id,
                    channelmanager::NextHopForward::ShortChannelId(requested_next_hop_scid),
                    outbound_channel.counterparty.node_id,
                    expected_outbound_amount_msat,
                    outbound_rgb_payment,
                )
                .expect("Forward should be valid");
        }
        Event::OnionMessageIntercepted { .. } => {
            // We don't use the onion message interception feature, so this event should never be
            // seen.
        }
        Event::OnionMessagePeerConnected { .. } => {
            // We don't use the onion message interception feature, so we have no use for this
            // event.
        }
        Event::BumpTransaction(event) => {
            unlocked_state
                .bump_tx_event_handler
                .handle_event(&event)
                .await
        }
        Event::ConnectionNeeded { node_id, addresses } => {
            // the task doesn't get the unlocked state, as it would keep the RGB wallet open for
            // as long as it tries to connect
            let peer_manager = Arc::clone(&unlocked_state.peer_manager);
            unlocked_state.background_tasks.spawn(async move {
                for address in addresses {
                    if let Ok(sockaddrs) = address.to_socket_addrs() {
                        for addr in sockaddrs {
                            let pm = Arc::clone(&peer_manager);
                            if connect_peer_if_necessary(node_id, addr, pm).await.is_ok() {
                                return;
                            }
                        }
                    }
                }
            });
        }
        Event::SplicePending { .. } => {
            // We don't use the splice feature, so this event should never be seen.
        }
        Event::SpliceFailed { .. } => {
            // We don't use the splice feature, so this event should never be seen.
        }
        Event::PersistStaticInvoice { .. } => {
            // We don't use the static invoice feature, so this event should never be seen.
        }
        Event::StaticInvoiceRequested { .. } => {
            // We don't use the static invoice feature, so this event should never be seen.
        }
        Event::FundingTransactionReadyForSigning { .. } => {
            // We don't use the interactive funding transaction construction feature, so this event should never be seen.
        }
    }
    Ok(())
}

impl RgbOutputSpender {
    fn try_spend_spendable_outputs(
        &self,
        descriptors: &[&SpendableOutputDescriptor],
        outputs: Vec<TxOut>,
        change_destination_script: ScriptBuf,
        feerate_sat_per_1000_weight: u32,
        locktime: Option<LockTime>,
        secp_ctx: &Secp256k1<All>,
    ) -> Result<bitcoin::Transaction, String> {
        let mut hasher = DefaultHasher::new();
        descriptors.hash(&mut hasher);
        let descriptors_hash = hasher.finish();
        let mut txes = self.txes.lock().unwrap();
        if let Some(tx) = txes.get(&descriptors_hash) {
            return Ok(tx.clone());
        }

        let mut vout = 0;
        let mut vanilla_descriptor = true;

        let mut txouts = outputs.clone();
        let mut asset_info: HashMap<ContractId, (u32, u64, String)> = map![];

        for outp in descriptors {
            let outpoint = match outp {
                SpendableOutputDescriptor::StaticPaymentOutput(descriptor) => descriptor.outpoint,
                SpendableOutputDescriptor::DelayedPaymentOutput(descriptor) => descriptor.outpoint,
                SpendableOutputDescriptor::StaticOutput { ref outpoint, .. } => *outpoint,
            };

            let txid = outpoint.txid;
            let txid_str = txid.to_string();

            let transfer_info_path = self
                .static_state
                .ldk_data_dir
                .join(format!("{txid_str}_transfer_info"));
            if !transfer_info_path.exists() {
                continue;
            };
            let transfer_info = read_rgb_transfer_info(&transfer_info_path);
            let amt_rgb = transfer_info
                .output_map
                .get(&outpoint.index.into())
                .copied()
                .expect("transfer info covers every spendable output of the transaction");
            if amt_rgb == 0 {
                continue;
            }

            vanilla_descriptor = false;

            let closing_height = self
                .rgb_wallet_wrapper
                .get_tx_height(txid_str.clone())
                .map_err(|e| format!("cannot get height of {txid_str}: {e}"))?
                .ok_or_else(|| format!("transaction {txid_str} is not confirmed yet"))?;
            let update_res = self
                .rgb_wallet_wrapper
                .update_witnesses(closing_height, vec![RgbTxid::from_str(&txid_str).unwrap()])
                .map_err(|e| format!("error while updating witnesses for {txid_str}: {e}"))?;
            if !update_res.failed.is_empty() {
                return Err(format!(
                    "failed to update witnesses for {txid_str}: {update_res:?}"
                ));
            }

            let contract_id = transfer_info.contract_id;

            let mut new_asset = false;
            let recipient_id = if let Some((_, _, recipient_id)) = asset_info.get(&contract_id) {
                recipient_id.clone()
            } else {
                new_asset = true;
                let receive_data = self
                    .rgb_wallet_wrapper
                    .witness_receive(
                        None,
                        Assignment::Any,
                        get_current_timestamp() + RGB_TRANSFER_CHAN_EXPIRATION_SECS,
                        vec![],
                        0,
                        Some(Encryption::Unsupported),
                    )
                    .map_err(|e| format!("cannot get a witness receive script: {e}"))?;
                let script_pubkey = script_buf_from_recipient_id(receive_data.recipient_id.clone())
                    .unwrap()
                    .unwrap();
                txouts.push(TxOut {
                    value: Amount::from_sat(DUST_LIMIT_MSAT / 1000),
                    script_pubkey,
                });
                receive_data.recipient_id
            };

            asset_info
                .entry(contract_id)
                .and_modify(|(_, a, _)| {
                    *a += amt_rgb;
                })
                .or_insert_with(|| (vout, amt_rgb, recipient_id));

            if new_asset {
                vout += 1;
            }
        }

        if vanilla_descriptor {
            return self
                .keys_manager
                .spend_spendable_outputs(
                    descriptors.as_ref(),
                    txouts,
                    change_destination_script,
                    feerate_sat_per_1000_weight,
                    locktime,
                    secp_ctx,
                )
                .map_err(|()| s!("cannot spend vanilla spendable outputs"));
        }

        let feerate_sat_per_1000_weight = FEE_RATE as u32 * 250; // 1 sat/vB = 250 sat/kw
        let (psbt, _expected_max_weight) =
            SpendableOutputDescriptor::create_spendable_outputs_psbt(
                secp_ctx,
                descriptors,
                txouts,
                change_destination_script,
                feerate_sat_per_1000_weight,
                locktime,
            )
            .map_err(|()| s!("cannot create the spendable outputs PSBT"))?;

        let mut asset_info_map = map![];
        for (contract_id, (vout, amt_rgb, _)) in asset_info.clone() {
            asset_info_map.insert(
                contract_id,
                AssetColoringInfo {
                    output_map: HashMap::from_iter([(vout, amt_rgb)]),
                    static_blinding: None,
                },
            );
        }

        let coloring_info = ColoringInfo {
            asset_info_map,
            static_blinding: None,
            nonce: None,
        };

        let mut psbt = RgbLibPsbt::from_str(&psbt.to_string()).expect("valid PSBT");
        let consignments = self
            .rgb_wallet_wrapper
            .color_psbt_and_consume(&mut psbt, coloring_info)
            .expect("coloring matches the amounts assigned to the spent outputs");

        let mut psbt = Psbt::from_str(&psbt.to_string()).expect("valid transaction");

        psbt = self
            .keys_manager
            .sign_spendable_outputs_psbt(descriptors, psbt, secp_ctx)
            .unwrap();

        let spending_tx = match psbt.extract_tx() {
            Ok(tx) => tx,
            Err(ExtractTxError::MissingInputValue { tx }) => tx,
            Err(e) => panic!("should never happen: {e}"),
        };

        let closing_txid = spending_tx.compute_txid().to_string();

        let handle = Handle::current();
        let _ = handle.enter();

        for consignment in consignments {
            let contract_id = consignment.contract_id();

            // persist consignment and hand it to rgb-lib (out-of-band)
            let consignment_path = self
                .static_state
                .ldk_data_dir
                .join(format!("consignment_{closing_txid}_{contract_id}"));
            consignment
                .save_file(&consignment_path)
                .map_err(|e| format!("cannot save consignment: {e}"))?;
            let consignment_path_str = consignment_path.to_string_lossy().to_string();
            let rgb_wallet_wrapper_copy = self.rgb_wallet_wrapper.clone();
            futures::executor::block_on(tokio::task::spawn_blocking(move || {
                rgb_wallet_wrapper_copy
                    .provide_out_of_band_consignment(consignment_path_str, vec![])
            }))
            .unwrap()
            .map_err(|e| format!("cannot provide consignment: {e}"))?;
            fs::remove_file(&consignment_path).unwrap();
        }

        txes.insert(descriptors_hash, spending_tx.clone());
        self.fs_store
            .write("", "", OUTPUT_SPENDER_TXES, txes.encode())
            .map_err(|e| format!("cannot persist output spender txes: {e}"))?;

        Ok(spending_tx)
    }
}

impl OutputSpender for RgbOutputSpender {
    fn spend_spendable_outputs(
        &self,
        descriptors: &[&SpendableOutputDescriptor],
        outputs: Vec<TxOut>,
        change_destination_script: ScriptBuf,
        feerate_sat_per_1000_weight: u32,
        locktime: Option<LockTime>,
        secp_ctx: &Secp256k1<All>,
    ) -> Result<bitcoin::Transaction, ()> {
        self.try_spend_spendable_outputs(
            descriptors,
            outputs,
            change_destination_script,
            feerate_sat_per_1000_weight,
            locktime,
            secp_ctx,
        )
        .map_err(|e| {
            tracing::error!("cannot spend spendable outputs, will retry: {e}");
        })
    }
}

pub(crate) async fn start_ldk(
    app_state: Arc<AppState>,
    mnemonic: Mnemonic,
    unlock_request: UnlockRequest,
) -> Result<(LdkBackgroundServices, Arc<UnlockedAppState>), APIError> {
    let static_state = &app_state.static_state;

    let ldk_data_dir = static_state.ldk_data_dir.clone();
    let ldk_data_dir_path = PathBuf::from(&ldk_data_dir);
    let logger = static_state.logger.clone();
    let bitcoin_network = static_state.network;
    let network: Network = bitcoin_network.into();
    let ldk_peer_listening_port = static_state.ldk_peer_listening_port;

    // The node announcement data, checked before anything is started (see "Running LDK" below)
    let mut ldk_announced_listen_addr = Vec::new();
    for addr in &unlock_request.announce_addresses {
        match SocketAddress::from_str(addr) {
            Ok(sa) => {
                ldk_announced_listen_addr.push(sa);
            }
            Err(_) => {
                return Err(APIError::InvalidAnnounceAddresses(format!(
                    "failed to parse address '{addr}'"
                )))
            }
        }
    }
    let ldk_announced_node_name = match &unlock_request.announce_alias {
        Some(s) => {
            if s.len() > 32 {
                return Err(APIError::InvalidAnnounceAlias(s!(
                    "cannot be longer than 32 bytes"
                )));
            }
            let mut bytes = [0; 32];
            bytes[..s.len()].copy_from_slice(s.as_bytes());
            bytes
        }
        None => [0; 32],
    };

    // RGB setup
    let indexer_url = &unlock_request.indexer_url;
    let bitcoind_auth: Option<BitcoindAuth> =
        unlock_request.bitcoind_auth.clone().map(|a| a.into());
    let indexer_protocol = check_indexer_url(indexer_url, bitcoind_auth.as_ref(), bitcoin_network)?;
    tracing::info!(
        "Connected to an indexer with the {} protocol",
        indexer_protocol
    );
    let indexer_config = match (indexer_protocol.clone(), bitcoind_auth) {
        (IndexerProtocol::Bitcoind, Some(auth)) => IndexerConfig::Bitcoind {
            url: indexer_url.to_string(),
            auth,
        },
        (IndexerProtocol::Electrum, _) => IndexerConfig::Electrum {
            url: indexer_url.to_string(),
        },
        (IndexerProtocol::Esplora, _) => IndexerConfig::Esplora {
            url: indexer_url.to_string(),
        },
        (IndexerProtocol::Bitcoind, None) => unreachable!("bitcoind is only detected with auth"),
    };
    let evm_chains: HashMap<u64, RgbLibEvmChain> = unlock_request
        .evm_chains
        .iter()
        .map(|(chain_id, chain)| (*chain_id, chain.clone().into()))
        .collect();

    // Initialize the chain backend for the requested sync mode
    let handle = tokio::runtime::Handle::current();
    let ChainSetup {
        backend,
        fee_estimator,
        broadcaster,
        chain_filter,
        initial_best_block,
    } = match &unlock_request.ldk_chain_sync {
        #[cfg(feature = "block-sync")]
        LdkChainSync::BlockSync {
            bitcoind_rpc_username,
            bitcoind_rpc_password,
            bitcoind_rpc_host,
            bitcoind_rpc_port,
        } => {
            // Initialize our bitcoind client.
            let bitcoind_client = match BitcoindClient::new(
                bitcoind_rpc_host.clone(),
                *bitcoind_rpc_port,
                bitcoind_rpc_username.clone(),
                bitcoind_rpc_password.clone(),
                handle.clone(),
                Arc::clone(&logger),
            )
            .await
            {
                Ok(client) => Arc::new(client),
                Err(e) => {
                    return Err(APIError::FailedBitcoindConnection(e.to_string()));
                }
            };

            // Check that the bitcoind we've connected to is running the network we expect
            let bitcoind_chain = bitcoind_client.get_blockchain_info().await.chain;
            if bitcoind_chain
                != match bitcoin_network {
                    BitcoinNetwork::Mainnet => "main",
                    BitcoinNetwork::Testnet => "test",
                    BitcoinNetwork::Testnet4 => "testnet4",
                    BitcoinNetwork::Regtest => "regtest",
                    BitcoinNetwork::Signet | BitcoinNetwork::SignetCustom => "signet",
                }
            {
                return Err(APIError::NetworkMismatch(bitcoind_chain, bitcoin_network));
            }

            // Poll for the best chain tip, used by the channel manager & spv client
            let polled_chain_tip = init::validate_best_block_header(bitcoind_client.as_ref())
                .await
                .expect("Failed to fetch best block header and best block");
            let initial_best_block = polled_chain_tip.to_best_block();

            ChainSetup {
                fee_estimator: bitcoind_client.clone(),
                broadcaster: bitcoind_client.clone(),
                backend: ChainBackend::BlockSync {
                    client: bitcoind_client,
                    polled_chain_tip,
                },
                chain_filter: None,
                initial_best_block,
            }
        }
        #[cfg(feature = "transaction-sync")]
        LdkChainSync::TransactionSync {
            indexer_url: ln_indexer_url,
        } => {
            // LDK can sync against a different indexer than the RGB wallet, but when the two
            // match the URL has already been checked above
            let ln_indexer_protocol = if ln_indexer_url == indexer_url {
                if indexer_protocol == IndexerProtocol::Bitcoind {
                    return Err(APIError::InvalidIndexer(s!(
                        "LDK transaction-sync needs an electrum or esplora indexer, not bitcoind"
                    )));
                }
                indexer_protocol.clone()
            } else {
                check_indexer_url(ln_indexer_url, None, bitcoin_network)?
            };
            let indexer_client = Arc::new(
                IndexerClient::new(
                    ln_indexer_url.to_string(),
                    ln_indexer_protocol.clone(),
                    handle.clone(),
                    Arc::clone(&logger),
                )
                .map_err(|e| APIError::InvalidIndexer(e.to_string()))?,
            );
            let tx_sync = Arc::new(
                IndexerSyncClient::new(
                    ln_indexer_url.to_string(),
                    ln_indexer_protocol,
                    Arc::clone(&logger),
                )
                .map_err(|e| APIError::InvalidIndexer(e.to_string()))?,
            );
            let initial_best_block = indexer_client
                .get_best_block()
                .map_err(|e| APIError::InvalidIndexer(e.to_string()))?;

            let chain_filter: Arc<dyn Filter + Send + Sync> = tx_sync.clone();
            ChainSetup {
                fee_estimator: indexer_client.clone(),
                broadcaster: indexer_client.clone(),
                backend: ChainBackend::TransactionSync {
                    client: indexer_client,
                    tx_sync,
                },
                chain_filter: Some(chain_filter),
                initial_best_block,
            }
        }
    };

    // Initialize the KeysManager
    // The key seed that we use to derive the node privkey (that corresponds to the node pubkey) and
    // other secret key material.
    let xkey: ExtendedKey = mnemonic
        .clone()
        .into_extended_key()
        .expect("a valid key should have been provided");
    let master_xprv = &xkey
        .into_xprv(network.into())
        .expect("should be possible to get an extended private key");
    let xprv: Xpriv = master_xprv
        .derive_priv(&Secp256k1_30::new(), &ChildNumber::Hardened { index: 535 })
        .unwrap();
    let ldk_seed: [u8; 32] = xprv.private_key.secret_bytes();
    let cur = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let keys_manager = Arc::new(KeysManager::new(
        &ldk_seed,
        cur.as_secs(),
        cur.subsec_nanos(),
        true,
        ldk_data_dir_path.clone(),
    ));

    // Initialize Persistence
    let fs_store = Arc::new(FilesystemStore::new(ldk_data_dir.clone()));
    let persister = Arc::new(MonitorUpdatingPersister::new(
        Arc::clone(&fs_store),
        Arc::clone(&logger),
        1000,
        Arc::clone(&keys_manager),
        Arc::clone(&keys_manager),
        Arc::clone(&broadcaster),
        Arc::clone(&fee_estimator),
    ));

    // Initialize the ChainMonitor
    // in transaction-sync mode `chain_filter` is the indexer chain source, so only relevant
    // transactions are watched; in block-sync mode it is `None` since full blocks are consumed
    let chain_monitor: Arc<ChainMonitor> = Arc::new(chainmonitor::ChainMonitor::new(
        chain_filter.clone(),
        Arc::clone(&broadcaster),
        Arc::clone(&logger),
        Arc::clone(&fee_estimator),
        Arc::clone(&persister),
        Arc::clone(&keys_manager),
        keys_manager.get_peer_storage_key(),
    ));

    // Read ChannelMonitor state from disk
    let mut channelmonitors = persister.read_all_channel_monitors_with_updates().unwrap();

    // Initialize routing ProbabilisticScorer
    let network_graph_path = ldk_data_dir.join("network_graph");
    let network_graph = Arc::new(disk::read_network(
        &network_graph_path,
        network,
        logger.clone(),
    ));

    let scorer_path = ldk_data_dir.join("scorer");
    let scorer = Arc::new(RwLock::new(disk::read_scorer(
        &scorer_path,
        Arc::clone(&network_graph),
        Arc::clone(&logger),
    )));

    // Create Routers
    let scoring_fee_params = ProbabilisticScoringFeeParameters::default();
    let router = Arc::new(DefaultRouter::new(
        network_graph.clone(),
        logger.clone(),
        keys_manager.clone(),
        scorer.clone(),
        scoring_fee_params,
    ));
    let message_router = Arc::new(DefaultMessageRouter::new(
        Arc::clone(&network_graph),
        Arc::clone(&keys_manager),
    ));

    // Initialize the ChannelManager
    let mut user_config = UserConfig::default();
    user_config
        .channel_handshake_limits
        .force_announced_channel_preference = false;
    user_config
        .channel_handshake_config
        .negotiate_anchors_zero_fee_htlc_tx = true;
    user_config.manually_accept_inbound_channels = true;
    let manager_file = fs::File::open(ldk_data_dir.join("manager"));
    // `restarting_node` and `channel_manager_blockhash` are only consumed by the block-sync
    // restart path
    #[cfg_attr(not(feature = "block-sync"), allow(unused_variables))]
    let restarting_node = manager_file.is_ok();
    #[cfg_attr(not(feature = "block-sync"), allow(unused_variables))]
    let (channel_manager_blockhash, channel_manager) = {
        if let Ok(f) = manager_file {
            let mut channel_monitor_references = Vec::new();
            for (_, channel_monitor) in channelmonitors.iter() {
                channel_monitor_references.push(channel_monitor);
            }
            let read_args = ChannelManagerReadArgs::new(
                keys_manager.clone(),
                keys_manager.clone(),
                keys_manager.clone(),
                fee_estimator.clone(),
                chain_monitor.clone(),
                broadcaster.clone(),
                router.clone(),
                Arc::clone(&message_router),
                logger.clone(),
                user_config,
                channel_monitor_references,
                ldk_data_dir_path.clone(),
            );
            <(BlockHash, ChannelManager)>::read(&mut BufReader::new(f), read_args).unwrap()
        } else {
            // We're starting a fresh node.
            let chain_params = ChainParameters {
                network,
                best_block: initial_best_block,
            };
            let fresh_channel_manager = channelmanager::ChannelManager::new(
                fee_estimator.clone(),
                chain_monitor.clone(),
                broadcaster.clone(),
                router.clone(),
                Arc::clone(&message_router),
                logger.clone(),
                keys_manager.clone(),
                keys_manager.clone(),
                keys_manager.clone(),
                user_config,
                chain_params,
                cur.as_secs() as u32,
                ldk_data_dir_path.clone(),
            );
            (initial_best_block.block_hash, fresh_channel_manager)
        }
    };

    // Prepare the RGB wallet
    let witness_version = WitnessVersion::Taproot;
    let mnemonic_str = mnemonic.to_string();
    let (_, account_xpub_vanilla, _) =
        get_account_data(&bitcoin_network, &mnemonic_str, false, witness_version).unwrap();
    let (_, account_xpub_colored, master_fingerprint) =
        get_account_data(&bitcoin_network, &mnemonic_str, true, witness_version).unwrap();
    let data_dir = static_state
        .storage_dir_path
        .clone()
        .to_string_lossy()
        .to_string();
    let keys = SinglesigKeys {
        account_xpub_vanilla: account_xpub_vanilla.to_string(),
        account_xpub_colored: account_xpub_colored.to_string(),
        vanilla_keychain: None,
        master_fingerprint: master_fingerprint.to_string(),
        mnemonic: Some(mnemonic.to_string()),
        witness_version,
    };
    // going online makes blocking requests (e.g. to check the EVM RPC endpoints), so it can't run
    // in the async context
    let wallet_data = rgb_wallet_data(data_dir, bitcoin_network);
    // as rgb-lib does, the EVM chains are ignored (neither checked nor used) if the wallet doesn't
    // support bridged assets, which are the only ones needing them
    let evm_chains_used = wallet_data.supported_schemas.contains(&AssetSchema::Bfa);
    if !evm_chains_used && !evm_chains.is_empty() {
        tracing::warn!("Ignoring the EVM chains, as bridged assets aren't supported on {network}");
    }
    // rgb-lib allows a single open instance of a wallet, so opening it fails if another one is
    // still around (e.g. another process using the same directory)
    let (rgb_wallet, rgb_online) = tokio::task::spawn_blocking(move || {
        let mut rgb_wallet = RgbLibWallet::new(wallet_data, keys)?;
        let rgb_online = rgb_wallet.go_online(OnlineOptions {
            indexer_config,
            skip_consistency_check: false,
            vanilla_sync_lookback: VANILLA_SYNC_LOOKBACK,
            failed_witness_receive_grace_secs: FAILED_WITNESS_RECEIVE_GRACE_SECS,
            proxy_auth_keys: HashMap::new(),
            evm_chains,
        })?;
        Ok::<_, RgbLibError>((rgb_wallet, rgb_online))
    })
    .await
    .unwrap()?;

    let rgb_wallet_wrapper = Arc::new(RgbLibWalletWrapper::new(
        Arc::new(Mutex::new(rgb_wallet)),
        rgb_online,
    ));
    // rgb-lib allows a single open instance of a wallet, so LDK uses this one, which it needs from
    // here on (nothing makes LDK operate a channel before) and until LDK is stopped. LDK needs it
    // while holding its own locks, so the wallet lock must never be held while calling LDK (the
    // wrapper only holds it for the duration of each wallet call)
    register_rgb_wallet(&ldk_data_dir_path, &rgb_wallet_wrapper.wallet, rgb_online);

    // Initialize the OutputSweeper.
    let txes = Arc::new(Mutex::new(disk::read_output_spender_txes(
        &ldk_data_dir.join(OUTPUT_SPENDER_TXES),
    )));
    let rgb_output_spender = Arc::new(RgbOutputSpender {
        static_state: static_state.clone(),
        rgb_wallet_wrapper: rgb_wallet_wrapper.clone(),
        keys_manager: keys_manager.clone(),
        fs_store: fs_store.clone(),
        txes,
    });
    // `sweeper_best_block` is only used by the block-sync restart path.
    #[cfg_attr(not(feature = "block-sync"), allow(unused_variables))]
    let (sweeper_best_block, output_sweeper) = match fs_store.read(
        OUTPUT_SWEEPER_PERSISTENCE_PRIMARY_NAMESPACE,
        OUTPUT_SWEEPER_PERSISTENCE_SECONDARY_NAMESPACE,
        OUTPUT_SWEEPER_PERSISTENCE_KEY,
    ) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let sweeper = OutputSweeper::new(
                channel_manager.current_best_block(),
                broadcaster.clone(),
                fee_estimator.clone(),
                None,
                rgb_output_spender,
                rgb_wallet_wrapper.clone(),
                fs_store.clone(),
                logger.clone(),
            );
            (channel_manager.current_best_block(), sweeper)
        }
        Ok(mut bytes) => {
            let read_args = (
                broadcaster.clone(),
                fee_estimator.clone(),
                None,
                rgb_output_spender.clone(),
                rgb_wallet_wrapper.clone(),
                fs_store.clone(),
                logger.clone(),
            );
            let mut reader = io::Cursor::new(&mut bytes);
            <(BestBlock, OutputSweeper)>::read(&mut reader, read_args)
                .expect("Failed to deserialize OutputSweeper")
        }
        Err(e) => panic!("Failed to read OutputSweeper with {e}"),
    };

    // Sync ChannelMonitors, ChannelManager and OutputSweeper to chain tip
    // block-sync replays blocks from bitcoind before the SPV client takes over, while
    // transaction-sync relies on the indexer via the `Confirm` interface
    #[cfg(feature = "block-sync")]
    let mut block_sync_cache = UnboundedCache::new();
    // with only block-sync built this is always set below, hence the allow
    #[cfg(feature = "block-sync")]
    #[cfg_attr(not(feature = "transaction-sync"), allow(unused_assignments))]
    let mut block_sync_chain_tip: Option<lightning_block_sync::poll::ValidatedBlockHeader> = None;

    match &backend {
        #[cfg(feature = "block-sync")]
        ChainBackend::BlockSync {
            client,
            polled_chain_tip,
        } => {
            let mut chain_listener_channel_monitors = Vec::new();
            let chain_tip = if restarting_node {
                let mut chain_listeners = vec![
                    (
                        channel_manager_blockhash,
                        &channel_manager as &(dyn chain::Listen + Send + Sync),
                    ),
                    (
                        sweeper_best_block.block_hash,
                        &output_sweeper as &(dyn chain::Listen + Send + Sync),
                    ),
                ];

                for (blockhash, channel_monitor) in channelmonitors.drain(..) {
                    let outpoint = channel_monitor.get_funding_txo();
                    chain_listener_channel_monitors.push((
                        blockhash,
                        (
                            channel_monitor,
                            broadcaster.clone(),
                            fee_estimator.clone(),
                            logger.clone(),
                        ),
                        outpoint,
                    ));
                }

                for monitor_listener_info in chain_listener_channel_monitors.iter_mut() {
                    chain_listeners.push((
                        monitor_listener_info.0,
                        &monitor_listener_info.1 as &(dyn chain::Listen + Send + Sync),
                    ));
                }

                let mut attempts = 3;
                loop {
                    match init::synchronize_listeners(
                        client.as_ref(),
                        network,
                        &mut block_sync_cache,
                        chain_listeners.clone(),
                    )
                    .await
                    {
                        Ok(res) => break res,
                        Err(e) => {
                            tracing::error!("Error synchronizing chain: {:?}", e);
                            attempts -= 1;
                            if attempts == 0 {
                                return Err(APIError::FailedBitcoindConnection(
                                    e.into_inner().to_string(),
                                ));
                            }
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }
            } else {
                *polled_chain_tip
            };
            block_sync_chain_tip = Some(chain_tip);

            // Give ChannelMonitors to ChainMonitor
            for (_, (channel_monitor, _, _, _), _) in chain_listener_channel_monitors {
                let channel_id = channel_monitor.channel_id();
                assert_eq!(
                    chain_monitor.load_existing_monitor(channel_id, channel_monitor),
                    Ok(ChannelMonitorUpdateStatus::Completed)
                );
            }
        }
        #[cfg(feature = "transaction-sync")]
        ChainBackend::TransactionSync { .. } => {
            // Give ChannelMonitors to ChainMonitor
            for (_, channel_monitor) in channelmonitors.drain(..) {
                let channel_id = channel_monitor.channel_id();
                assert_eq!(
                    chain_monitor.load_existing_monitor(channel_id, channel_monitor),
                    Ok(ChannelMonitorUpdateStatus::Completed)
                );
            }
        }
    }

    // Optional: Initialize the P2PGossipSync
    let gossip_sync: Arc<PeerGossipSync> = Arc::new(P2PGossipSync::new(
        Arc::clone(&network_graph),
        None,
        Arc::clone(&logger),
    ));

    // Initialize an OMDomainResolver as a service to other nodes.
    // As a service to other LDK users, using an `OMDomainResolver` allows others to resolve BIP
    // 353 Human Readable Names for others, providing them DNSSEC proofs over lightning onion
    // messages. Doing this only makes sense for an always-online public routing node, and doesn't
    // provide you any direct value, but it's nice to offer the service for others.
    let channel_manager: Arc<ChannelManager> = Arc::new(channel_manager);
    let resolver = "8.8.8.8:53".to_socket_addrs().unwrap().next().unwrap();
    let domain_resolver = Arc::new(OMDomainResolver::new(
        resolver,
        Some(Arc::clone(&channel_manager)),
    ));

    // Initialize the PeerManager
    let onion_messenger: Arc<OnionMessenger> = Arc::new(LdkOnionMessenger::new(
        Arc::clone(&keys_manager),
        Arc::clone(&keys_manager),
        Arc::clone(&logger),
        Arc::clone(&channel_manager),
        Arc::clone(&message_router),
        Arc::clone(&channel_manager),
        Arc::clone(&channel_manager),
        domain_resolver,
        IgnoringMessageHandler {},
    ));
    let mut ephemeral_bytes = [0; 32];
    let current_time = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    rand::rng().fill_bytes(&mut ephemeral_bytes);
    let max_aggregated_media_size_per_channel_mb =
        static_state.max_aggregated_media_size_per_channel_mb as usize * 1024 * 1024;
    let rgb_file_transfer_handler: Arc<RgbFileTransferHandler> =
        Arc::new(RgbFileTransferHandler::new(
            ldk_data_dir_path.clone(),
            Arc::clone(&channel_manager) as Arc<dyn PeerChannelGate>,
            static_state.max_pending_consignments,
            max_aggregated_media_size_per_channel_mb,
            static_state.max_media_files_per_channel,
        ));
    rgb_file_transfer_handler.cleanup_orphans_from_previous_run();
    let lightning_msg_handler = MessageHandler {
        chan_handler: channel_manager.clone(),
        route_handler: gossip_sync.clone(),
        onion_message_handler: onion_messenger.clone(),
        custom_message_handler: Arc::clone(&rgb_file_transfer_handler),
        send_only_message_handler: Arc::clone(&chain_monitor),
    };
    let peer_manager: Arc<PeerManager> = Arc::new(PeerManager::new(
        lightning_msg_handler,
        current_time.try_into().unwrap(),
        &ephemeral_bytes,
        logger.clone(),
        Arc::clone(&keys_manager),
    ));

    // Install a UTXO lookup in the P2PGossipSync
    let peer_manager_wake = Arc::new({
        let peer_manager = Arc::clone(&peer_manager);
        move || peer_manager.process_events()
    });
    let utxo_lookup: Arc<dyn UtxoLookup + Send + Sync> = match &backend {
        #[cfg(feature = "block-sync")]
        ChainBackend::BlockSync { client, .. } => Arc::new(BlockSyncGossipVerifier::new(
            Arc::clone(&client.bitcoind_rpc_client),
            Arc::clone(&gossip_sync),
            peer_manager_wake,
            handle.clone(),
        )),
        #[cfg(feature = "transaction-sync")]
        ChainBackend::TransactionSync { client, .. } => Arc::new(IndexerGossipVerifier::new(
            Arc::clone(client),
            Arc::clone(&gossip_sync),
            peer_manager_wake,
        )),
    };
    gossip_sync.add_utxo_lookup(Some(utxo_lookup));

    // ## Running LDK
    // Nothing must return an error from here on: the tasks spawned below would be left running,
    // with what they hold (e.g. the RGB wallet, which then couldn't be opened by the next unlock,
    // or the peer port)

    let stop_processing = Arc::new(AtomicBool::new(false));

    // Connect and Disconnect Blocks
    let output_sweeper: Arc<OutputSweeper> = Arc::new(output_sweeper);
    let stop_listen = Arc::clone(&stop_processing);
    let chain_sync = match backend {
        #[cfg(feature = "block-sync")]
        ChainBackend::BlockSync { client, .. } => {
            let channel_manager_listener = channel_manager.clone();
            let chain_monitor_listener = chain_monitor.clone();
            let output_sweeper_listener = output_sweeper.clone();
            let chain_tip =
                block_sync_chain_tip.expect("block-sync chain tip is set while syncing listeners");
            let mut cache = block_sync_cache;
            tokio::spawn(async move {
                let chain_poller = poll::ChainPoller::new(client.as_ref(), network);
                let chain_listener = (
                    chain_monitor_listener,
                    &(channel_manager_listener, output_sweeper_listener),
                );
                let mut spv_client =
                    SpvClient::new(chain_tip, chain_poller, &mut cache, &chain_listener);
                loop {
                    if stop_listen.load(Ordering::Acquire) {
                        return;
                    }
                    if let Err(e) = spv_client.poll_best_tip().await {
                        tracing::error!("Error while polling best tip: {:?}", e);
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            })
        }
        #[cfg(feature = "transaction-sync")]
        ChainBackend::TransactionSync { tx_sync, .. } => {
            let confirmables: Vec<Arc<dyn Confirm + Send + Sync>> = vec![
                channel_manager.clone(),
                chain_monitor.clone(),
                output_sweeper.clone(),
            ];
            // bring everything up to the current tip before starting to serve
            sync_chain_data(tx_sync.clone(), confirmables.clone())
                .await
                .map_err(|e| APIError::InvalidIndexer(e.to_string()))?;
            tokio::spawn(async move {
                loop {
                    if stop_listen.load(Ordering::Acquire) {
                        return;
                    }
                    if let Err(e) = sync_chain_data(tx_sync.clone(), confirmables.clone()).await {
                        tracing::error!("Error while syncing via indexer: {:?}", e);
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            })
        }
    };

    // Initialize networking
    let peer_manager_connection_handler = peer_manager.clone();
    let listening_port = ldk_peer_listening_port;
    let stop_listen = Arc::clone(&stop_processing);
    tokio::spawn(async move {
        let listener = tokio::net::TcpListener::bind(format!("[::]:{listening_port}"))
            .await
            .expect("Failed to bind to listen port - is something else already listening on it?");
        loop {
            let peer_mgr = peer_manager_connection_handler.clone();
            let tcp_stream = listener.accept().await.unwrap().0;
            if stop_listen.load(Ordering::Acquire) {
                return;
            }
            tokio::spawn(async move {
                lightning_net_tokio::setup_inbound(
                    peer_mgr.clone(),
                    tcp_stream.into_std().unwrap(),
                )
                .await;
            });
        }
    });

    let inbound_payments = Arc::new(Mutex::new(disk::read_inbound_payment_info(
        &ldk_data_dir.join(INBOUND_PAYMENTS_FNAME),
    )));
    let outbound_payments = Arc::new(Mutex::new(disk::read_outbound_payment_info(
        &ldk_data_dir.join(OUTBOUND_PAYMENTS_FNAME),
    )));

    let bump_tx_event_handler = Arc::new(BumpTransactionEventHandler::new(
        Arc::clone(&broadcaster),
        Arc::new(Wallet::new(rgb_wallet_wrapper.clone(), Arc::clone(&logger))),
        Arc::clone(&keys_manager),
        Arc::clone(&logger),
    ));

    // Persist ChannelManager and NetworkGraph
    let persister = Arc::new(FilesystemStore::new(ldk_data_dir_path.clone()));

    // Read swaps info
    let maker_swaps = Arc::new(Mutex::new(disk::read_swaps_info(
        &ldk_data_dir.join(MAKER_SWAPS_FNAME),
    )));
    let taker_swaps = Arc::new(Mutex::new(disk::read_swaps_info(
        &ldk_data_dir.join(TAKER_SWAPS_FNAME),
    )));

    // Read channel IDs info
    let channel_ids_map = Arc::new(Mutex::new(disk::read_channel_ids_info(
        &ldk_data_dir.join(CHANNEL_IDS_FNAME),
    )));

    let unlocked_state = Arc::new(UnlockedAppState {
        channel_manager: Arc::clone(&channel_manager),
        inbound_payments,
        keys_manager,
        network_graph,
        chain_monitor: chain_monitor.clone(),
        onion_messenger: onion_messenger.clone(),
        outbound_payments,
        peer_manager: Arc::clone(&peer_manager),
        rgb_file_transfer_handler: Arc::clone(&rgb_file_transfer_handler),
        fs_store: Arc::clone(&fs_store),
        bump_tx_event_handler,
        rgb_wallet_wrapper,
        maker_swaps,
        taker_swaps,
        router: Arc::clone(&router),
        output_sweeper: Arc::clone(&output_sweeper),
        channel_ids_map,
        background_tasks: BackgroundTasks::default(),
    });

    let recent_payments_payment_ids = channel_manager
        .list_recent_payments()
        .into_iter()
        .map(|p| match p {
            RecentPaymentDetails::Pending { payment_id, .. } => payment_id,
            RecentPaymentDetails::Fulfilled { payment_id, .. } => payment_id,
            RecentPaymentDetails::Abandoned { payment_id, .. } => payment_id,
            RecentPaymentDetails::AwaitingInvoice { payment_id } => payment_id,
        })
        .collect::<Vec<PaymentId>>();
    unlocked_state.fail_outbound_pending_payments(recent_payments_payment_ids);

    // Handle LDK Events
    let unlocked_state_copy = Arc::clone(&unlocked_state);
    let static_state_copy = Arc::clone(static_state);
    let event_handler = move |event: Event| {
        let unlocked_state_copy = Arc::clone(&unlocked_state_copy);
        let static_state_copy = Arc::clone(&static_state_copy);
        async move { handle_ldk_events(event, unlocked_state_copy, static_state_copy).await }
    };

    // Background Processing
    let (bp_exit, bp_exit_check) = tokio::sync::watch::channel(());
    let bp_fut = process_events_async(
        persister,
        event_handler,
        chain_monitor.clone(),
        channel_manager.clone(),
        Some(onion_messenger),
        GossipSync::p2p(gossip_sync),
        peer_manager.clone(),
        NO_LIQUIDITY_MANAGER,
        Some(Arc::clone(&output_sweeper)),
        logger.clone(),
        Some(scorer.clone()),
        move |t| {
            let mut bp_exit_fut_check = bp_exit_check.clone();
            Box::pin(async move {
                tokio::select! {
                    _ = tokio::time::sleep(t) => false,
                    _ = bp_exit_fut_check.changed() => true,
                }
            })
        },
        false,
        || {
            Some(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap(),
            )
        },
    );
    let background_processor = tokio::spawn({
        let stop = Arc::clone(&stop_processing);
        let cancel = app_state.cancel_token.clone();
        async move {
            let res = bp_fut.await;
            if !stop.load(Ordering::Acquire) {
                let msg = format!("background processor exited: {res:?}");
                tracing::error!("{msg}");
                let _ = FATAL_ERROR.set(msg);
                cancel.cancel();
            }
            res
        }
    });

    // Regularly reconnect to channel peers.
    let connect_cm = Arc::clone(&channel_manager);
    let connect_pm = Arc::clone(&peer_manager);
    let peer_data_path = ldk_data_dir.join(CHANNEL_PEER_DATA);
    let stop_connect = Arc::clone(&stop_processing);
    unlocked_state.background_tasks.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match disk::read_channel_peer_data(&peer_data_path) {
                Ok(info) => {
                    for node_id in connect_cm
                        .list_channels()
                        .iter()
                        .map(|chan| chan.counterparty.node_id)
                        .filter(|id| connect_pm.peer_by_node_id(id).is_none())
                    {
                        if stop_connect.load(Ordering::Acquire) {
                            return;
                        }
                        for (pubkey, peer_addr) in info.iter() {
                            if *pubkey == node_id {
                                let _ =
                                    do_connect_peer(*pubkey, *peer_addr, Arc::clone(&connect_pm))
                                        .await;
                            }
                        }
                    }
                }
                Err(e) => tracing::error!(
                    "ERROR: errored reading channel peer info from disk: {:?}",
                    e
                ),
            }
        }
    });

    // cleanup the buffers of RGB file transfers a peer started and never finished
    let sweep_handler = Arc::clone(&rgb_file_transfer_handler);
    let stop_sweep = Arc::clone(&stop_processing);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(REASSEMBLY_SWEEP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if stop_sweep.load(Ordering::Acquire) {
                return;
            }
            sweep_handler.sweep_stale_state();
        }
    });

    // Regularly broadcast our node_announcement. This is only required (or possible) if we have
    // some public channels.
    let peer_man = Arc::clone(&peer_manager);
    let chan_man = Arc::clone(&channel_manager);
    unlocked_state.background_tasks.spawn(async move {
        // First wait a minute until we have some peers and maybe have opened a channel.
        tokio::time::sleep(Duration::from_secs(60)).await;
        // Then, update our announcement once an hour to keep it fresh but avoid unnecessary churn
        // in the global gossip network.
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            // Don't bother trying to announce if we don't have any public channls, though our
            // peers should drop such an announcement anyway. Note that announcement may not
            // propagate until we have a channel with 6+ confirmations.
            if chan_man
                .list_channels()
                .iter()
                .any(|chan| chan.is_announced)
            {
                peer_man.broadcast_node_announcement(
                    [0; 3],
                    ldk_announced_node_name,
                    ldk_announced_listen_addr.clone(),
                );
            }
        }
    });

    tracing::info!("LDK logs are available at <your-supplied-ldk-data-dir-path>/.ldk/logs");
    tracing::info!("Local Node ID is {}", channel_manager.get_our_node_id());

    Ok((
        LdkBackgroundServices {
            stop_processing,
            peer_manager: peer_manager.clone(),
            bp_exit,
            background_processor: Some(background_processor),
            chain_sync: Some(chain_sync),
            background_tasks: unlocked_state.background_tasks.clone(),
        },
        unlocked_state,
    ))
}

impl AppState {
    fn stop_ldk(&self) -> Option<StoppingLdk> {
        let mut ldk_background_services = self.get_ldk_background_services();

        if ldk_background_services.is_none() {
            // node is locked
            tracing::info!("LDK is not running");
            return None;
        }

        let ldk_background_services = ldk_background_services.as_mut().unwrap();

        // Disconnect our peers and stop accepting new connections. This ensures we don't continue
        // updating our channel data after we've stopped the background processor.
        ldk_background_services
            .stop_processing
            .store(true, Ordering::Release);
        ldk_background_services.peer_manager.disconnect_all_peers();

        // Stop the background processor. Its `bp_exit` receiver lives inside the
        // `process_events_async` future, so nothing to signal if the background processor is
        // already gone. Also, send can find no receiver during a panic (racy).
        let background_processor = if !ldk_background_services.bp_exit.is_closed() {
            let _ = ldk_background_services.bp_exit.send(());
            ldk_background_services.background_processor.take()
        } else {
            None
        };

        Some(StoppingLdk {
            peer_manager: ldk_background_services.peer_manager.clone(),
            background_processor,
            chain_sync: ldk_background_services.chain_sync.take(),
            background_tasks: ldk_background_services.background_tasks.clone(),
        })
    }
}

pub(crate) async fn stop_ldk(app_state: Arc<AppState>) {
    tracing::info!("Stopping LDK");

    let mut stopping = app_state.stop_ldk();

    if let Some(stopping) = &mut stopping {
        if let Some(join_handle) = stopping.background_processor.take() {
            // this runs while shutting down, possibly because the background processor itself
            // died, so its outcome is reported instead of unwrapped
            match join_handle.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::error!("Background processor returned an error: {e}"),
                Err(e) => tracing::error!("Background processor task did not complete: {e}"),
            }
        }
        // the background processor was the last one starting these (when handling events)
        stopping.background_tasks.shutdown().await;
    }

    // connect to the peer port so it can be released
    let peer_port = app_state.static_state.ldk_peer_listening_port;
    let sock_addr = SocketAddr::from(([127, 0, 0, 1], peer_port));
    let _ = check_port_is_available(peer_port);
    // check the peer port has been released
    let t_0 = OffsetDateTime::now_utc();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if TcpListener::bind(sock_addr).is_ok() {
            break;
        }
        if (OffsetDateTime::now_utc() - t_0).as_seconds_f32() > 10.0 {
            tracing::error!("LDK peer port {peer_port} was not released within 10s");
            break;
        }
    }

    if let Some(stopping) = stopping {
        // the chain sync is left to complete the round it's in (it can't be aborted while it
        // calls LDK): it holds the RGB wallet, which is closed only once the task is gone
        if let Some(join_handle) = stopping.chain_sync {
            if let Err(e) = join_handle.await {
                tracing::error!("Chain sync task did not complete: {e}");
            }
        }
        // nothing is left that can connect to a peer, so no peer can be connected after this,
        // which also disconnects the ones that got connected while stopping
        stopping.peer_manager.disconnect_all_peers();
    }

    tracing::info!("Stopped LDK");
}

#[cfg(test)]
mod tests {
    use rgb_lib::keys::generate_keys;
    use rgb_lib::wallet::RgbWalletOpsOffline;

    use super::*;

    fn new_rgb_wallet(
        test_name: &str,
        bitcoin_network: BitcoinNetwork,
    ) -> Result<RgbLibWallet, RgbLibError> {
        let data_dir = PathBuf::from(format!("tmp/rgb_wallet_data/{test_name}"));
        let _ = fs::remove_dir_all(&data_dir);
        fs::create_dir_all(&data_dir).unwrap();
        let keys = generate_keys(bitcoin_network, WitnessVersion::Taproot);
        RgbLibWallet::new(
            rgb_wallet_data(data_dir.to_string_lossy().to_string(), bitcoin_network),
            SinglesigKeys {
                account_xpub_vanilla: keys.account_xpub_vanilla,
                account_xpub_colored: keys.account_xpub_colored,
                vanilla_keychain: None,
                master_fingerprint: keys.master_fingerprint,
                mnemonic: Some(keys.mnemonic),
                witness_version: keys.witness_version,
            },
        )
    }

    // IFA and BFA can't be used on mainnet, so a mainnet node must not have its wallet support
    // them (allow_reckless_schemas stays false), else it can't even create the wallet
    #[test]
    fn rgb_wallet_mainnet() {
        let wallet = new_rgb_wallet("mainnet", BitcoinNetwork::Mainnet).unwrap();
        assert_eq!(
            wallet.get_wallet_data().supported_schemas,
            vec![AssetSchema::Nia, AssetSchema::Cfa, AssetSchema::Uda]
        );
    }

    #[test]
    fn rgb_wallet_regtest() {
        let wallet = new_rgb_wallet("regtest", BitcoinNetwork::Regtest).unwrap();
        assert_eq!(
            wallet.get_wallet_data().supported_schemas,
            vec![
                AssetSchema::Nia,
                AssetSchema::Cfa,
                AssetSchema::Uda,
                AssetSchema::Ifa,
                AssetSchema::Bfa,
            ]
        );
    }
}
