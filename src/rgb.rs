use bitcoin::blockdata::constants::WITNESS_SCALE_FACTOR;
use bitcoin::blockdata::script::ScriptBuf;
use bitcoin::hashes::Hash;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::psbt::Psbt;
use bitcoin::{Address, Network, OutPoint, Transaction, TxOut, WPubkeyHash};
use hex::DisplayHex;
use lightning::events::bump_transaction::{Utxo, WalletSource};
use lightning::ln::types::ChannelId;
use lightning::rgb_utils::{
    get_rgb_channel_info_path, is_channel_rgb, parse_rgb_channel_info, RgbInfo,
};
use lightning::sign::ChangeDestinationSource;
use lightning::util::async_poll::AsyncResult;
use rgb_lib::{
    bdk_wallet::SignOptions,
    bitcoin::psbt::Psbt as BitcoinPsbt,
    wallet::{
        rust_only::{check_proxy_url, ColoringInfo},
        AssetCFA, AssetFilter, AssetIFA, AssetNIA, AssetUDA, Assets, Balance, BtcBalance, Media,
        Metadata, Online, OperationResult, ReceiveData, Recipient, RefreshFilter, RefreshResult,
        RefreshedTransfer, RgbWalletOpsOffline, RgbWalletOpsOnline, SendBeginResult, SinglesigKeys,
        SyncOptions, Transaction as RgbLibTransaction, Transfer, TransferScope, TransportEndpoint,
        Unspent, Wallet as RgbLibWallet,
    },
    AssetSchema, Assignment, BitcoinNetwork, ContractId, Encryption, Error as RgbLibError, Fascia,
    ReceiveAmountPolicy, RgbTransfer, RgbTxid, UpdateRes, WitnessOrd,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::{error::APIError, utils::UnlockedAppState};

impl UnlockedAppState {
    pub(crate) fn rgb_abort_pending_vanilla_tx(&self, txid: String) -> Result<(), RgbLibError> {
        self.rgb_wallet_wrapper.abort_pending_vanilla_tx(txid)
    }

    pub(crate) fn rgb_blind_receive(
        &self,
        asset_id: Option<String>,
        assignment: Assignment,
        expiration_timestamp: u64,
        transport_endpoints: Vec<String>,
        min_confirmations: u8,
        encryption: Option<Encryption>,
    ) -> Result<ReceiveData, RgbLibError> {
        self.rgb_wallet_wrapper.blind_receive(
            asset_id,
            assignment,
            expiration_timestamp,
            transport_endpoints,
            min_confirmations,
            encryption,
        )
    }

    pub(crate) fn rgb_consume_fascia(
        &self,
        fascia: Fascia,
        witness_ord: Option<WitnessOrd>,
    ) -> Result<(), RgbLibError> {
        self.rgb_wallet_wrapper.consume_fascia(fascia, witness_ord)
    }

    pub(crate) fn rgb_create_consignments(&self, psbt: String) -> Result<(), RgbLibError> {
        self.rgb_wallet_wrapper.create_consigments(psbt)
    }

    pub(crate) fn rgb_create_utxos(
        &self,
        up_to: bool,
        num: u8,
        size: u32,
        fee_rate: u64,
        skip_sync: bool,
    ) -> Result<u8, RgbLibError> {
        self.rgb_wallet_wrapper
            .create_utxos(up_to, num, size, fee_rate, skip_sync)
    }

    pub(crate) fn rgb_fail_transfers(
        &self,
        batch_transfer_idx: Option<i32>,
        no_asset_only: bool,
        skip_sync: bool,
    ) -> Result<bool, RgbLibError> {
        self.rgb_wallet_wrapper
            .fail_transfers(batch_transfer_idx, no_asset_only, skip_sync)
    }

    pub(crate) fn rgb_get_address(&self) -> Result<String, RgbLibError> {
        self.rgb_wallet_wrapper.get_address()
    }

    pub(crate) fn rgb_get_asset_balance(
        &self,
        contract_id: ContractId,
    ) -> Result<Balance, RgbLibError> {
        self.rgb_wallet_wrapper.get_asset_balance(contract_id)
    }

    pub(crate) fn rgb_get_asset_metadata(
        &self,
        contract_id: ContractId,
    ) -> Result<Metadata, RgbLibError> {
        self.rgb_wallet_wrapper.get_asset_metadata(contract_id)
    }

    pub(crate) fn rgb_get_btc_balance(&self, skip_sync: bool) -> Result<BtcBalance, RgbLibError> {
        self.rgb_wallet_wrapper.get_btc_balance(skip_sync)
    }

    pub(crate) fn rgb_get_fee_estimation(&self, blocks: u16) -> Result<f64, RgbLibError> {
        self.rgb_wallet_wrapper.get_fee_estimation(blocks)
    }

    pub(crate) fn rgb_get_keys(&self) -> SinglesigKeys {
        self.rgb_wallet_wrapper.get_keys()
    }

    pub(crate) fn rgb_get_media_dir(&self) -> PathBuf {
        self.rgb_wallet_wrapper.get_media_dir()
    }

    pub(crate) fn rgb_get_send_consignment_path(
        &self,
        asset_id: &str,
        transfer_id: &str,
    ) -> PathBuf {
        self.rgb_wallet_wrapper
            .get_send_consignment_path(asset_id, transfer_id)
    }

    pub(crate) fn rgb_inflate(
        &self,
        asset_id: String,
        inflation_amounts: Vec<u64>,
        fee_rate: u64,
        min_confirmations: u8,
    ) -> Result<OperationResult, RgbLibError> {
        self.rgb_wallet_wrapper
            .inflate(asset_id, inflation_amounts, fee_rate, min_confirmations)
    }

    pub(crate) fn rgb_issue_asset_cfa(
        &self,
        name: String,
        details: Option<String>,
        precision: u8,
        amounts: Vec<u64>,
        file_path: Option<String>,
    ) -> Result<AssetCFA, RgbLibError> {
        self.rgb_wallet_wrapper
            .issue_asset_cfa(name, details, precision, amounts, file_path)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rgb_issue_asset_ifa(
        &self,
        ticker: Option<String>,
        name: String,
        precision: u8,
        amounts: Vec<u64>,
        inflation_amounts: Vec<u64>,
        reject_list_url: Option<String>,
        link_right: bool,
        linked_from_contract: Option<String>,
        skip_contract_checks: bool,
    ) -> Result<AssetIFA, RgbLibError> {
        self.rgb_wallet_wrapper.issue_asset_ifa(
            ticker,
            name,
            precision,
            amounts,
            inflation_amounts,
            reject_list_url,
            link_right,
            linked_from_contract,
            skip_contract_checks,
        )
    }

    pub(crate) fn rgb_issue_asset_nia(
        &self,
        ticker: String,
        name: String,
        precision: u8,
        amounts: Vec<u64>,
    ) -> Result<AssetNIA, RgbLibError> {
        self.rgb_wallet_wrapper
            .issue_asset_nia(ticker, name, precision, amounts)
    }

    pub(crate) fn rgb_issue_asset_uda(
        &self,
        ticker: String,
        name: String,
        details: Option<String>,
        precision: u8,
        media_file_path: Option<String>,
        attachments_file_paths: Vec<String>,
    ) -> Result<AssetUDA, RgbLibError> {
        self.rgb_wallet_wrapper.issue_asset_uda(
            ticker,
            name,
            details,
            precision,
            media_file_path,
            attachments_file_paths,
        )
    }

    pub(crate) fn rgb_link(
        &self,
        asset_id: String,
        linked_to_contract: String,
        fee_rate: u64,
        min_confirmations: u8,
        skip_contract_checks: bool,
    ) -> Result<OperationResult, RgbLibError> {
        self.rgb_wallet_wrapper.link(
            asset_id,
            linked_to_contract,
            fee_rate,
            min_confirmations,
            skip_contract_checks,
        )
    }

    pub(crate) fn rgb_list_assets(
        &self,
        filter_asset_schemas: Vec<AssetSchema>,
    ) -> Result<Assets, RgbLibError> {
        self.rgb_wallet_wrapper.list_assets(filter_asset_schemas)
    }

    pub(crate) fn rgb_list_asset_media(
        &self,
        asset_id: String,
    ) -> Result<HashSet<Media>, RgbLibError> {
        self.rgb_wallet_wrapper.list_asset_media(asset_id)
    }

    pub(crate) fn rgb_list_transactions(
        &self,
        skip_sync: bool,
    ) -> Result<Vec<RgbLibTransaction>, RgbLibError> {
        self.rgb_wallet_wrapper.list_transactions(skip_sync)
    }

    pub(crate) fn rgb_list_transfers(
        &self,
        asset_filter: AssetFilter,
        txid: Option<String>,
    ) -> Result<Vec<Transfer>, RgbLibError> {
        self.rgb_wallet_wrapper.list_transfers(asset_filter, txid)
    }

    pub(crate) fn rgb_list_unspents(
        &self,
        settled_only: bool,
        skip_sync: bool,
    ) -> Result<Vec<Unspent>, RgbLibError> {
        self.rgb_wallet_wrapper
            .list_unspents(settled_only, skip_sync)
    }

    pub(crate) fn rgb_provide_out_of_band_ack(
        &self,
        recipient_id: String,
    ) -> Result<Option<OperationResult>, RgbLibError> {
        self.rgb_wallet_wrapper
            .provide_out_of_band_ack(recipient_id)
    }

    pub(crate) fn rgb_provide_out_of_band_consignment(
        &self,
        consignment_path: String,
        media_file_paths: Vec<String>,
    ) -> Result<RefreshResult, RgbLibError> {
        self.rgb_wallet_wrapper
            .provide_out_of_band_consignment(consignment_path, media_file_paths)
    }

    pub(crate) fn rgb_refresh(
        &self,
        asset_id: Option<String>,
        filter: Vec<RefreshFilter>,
        skip_sync: bool,
    ) -> Result<RefreshResult, RgbLibError> {
        self.rgb_wallet_wrapper.refresh(asset_id, filter, skip_sync)
    }

    pub(crate) fn rgb_save_new_asset(
        &self,
        consignment: RgbTransfer,
        offchain_txid: String,
    ) -> Result<(), RgbLibError> {
        self.rgb_wallet_wrapper
            .save_new_asset(consignment, offchain_txid)
    }

    pub(crate) fn rgb_send(
        &self,
        recipient_map: HashMap<String, Vec<Recipient>>,
        donation: bool,
        fee_rate: u64,
        min_confirmations: u8,
        expiration_timestamp: u64,
        sender_transport_endpoint: Option<String>,
    ) -> Result<OperationResult, RgbLibError> {
        self.rgb_wallet_wrapper.send(
            recipient_map,
            donation,
            fee_rate,
            min_confirmations,
            expiration_timestamp,
            sender_transport_endpoint,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rgb_send_begin(
        &self,
        recipient_map: HashMap<String, Vec<Recipient>>,
        donation: bool,
        fee_rate: u64,
        min_confirmations: u8,
        expiration_timestamp: u64,
        sender_transport_endpoint: Option<String>,
        dry_run: bool,
    ) -> Result<SendBeginResult, RgbLibError> {
        self.rgb_wallet_wrapper.send_begin(
            recipient_map,
            donation,
            fee_rate,
            min_confirmations,
            expiration_timestamp,
            sender_transport_endpoint,
            dry_run,
        )
    }

    pub(crate) fn rgb_send_btc(
        &self,
        address: String,
        amount: u64,
        fee_rate: u64,
        skip_sync: bool,
    ) -> Result<String, RgbLibError> {
        self.rgb_wallet_wrapper
            .send_btc(address, amount, fee_rate, skip_sync)
    }

    pub(crate) fn rgb_send_btc_begin(
        &self,
        address: String,
        amount: u64,
        fee_rate: u64,
        dry_run: bool,
    ) -> Result<String, RgbLibError> {
        self.rgb_wallet_wrapper
            .send_btc_begin(address, amount, fee_rate, dry_run)
    }

    pub(crate) fn rgb_send_btc_end(&self, signed_psbt: String) -> Result<String, RgbLibError> {
        self.rgb_wallet_wrapper.send_btc_end(signed_psbt)
    }

    pub(crate) fn rgb_send_end_db_update_only(
        &self,
        signed_psbt: String,
    ) -> Result<OperationResult, RgbLibError> {
        self.rgb_wallet_wrapper.send_end_db_update_only(signed_psbt)
    }

    pub(crate) fn rgb_sign_psbt(&self, unsigned_psbt: String) -> Result<String, RgbLibError> {
        self.rgb_wallet_wrapper.sign_psbt(unsigned_psbt)
    }

    pub(crate) fn rgb_sync(&self, options: SyncOptions) -> Result<(), RgbLibError> {
        self.rgb_wallet_wrapper.sync(options)
    }

    pub(crate) fn rgb_upsert_witness(
        &self,
        witness_id: RgbTxid,
        witness_ord: WitnessOrd,
    ) -> Result<(), RgbLibError> {
        self.rgb_wallet_wrapper
            .upsert_witness(witness_id, witness_ord)
    }

    pub(crate) fn rgb_witness_receive(
        &self,
        asset_id: Option<String>,
        assignment: Assignment,
        expiration_timestamp: u64,
        transport_endpoints: Vec<String>,
        min_confirmations: u8,
        encryption: Option<Encryption>,
    ) -> Result<ReceiveData, RgbLibError> {
        self.rgb_wallet_wrapper.witness_receive(
            asset_id,
            assignment,
            expiration_timestamp,
            transport_endpoints,
            min_confirmations,
            encryption,
        )
    }
}

pub(crate) struct RgbLibWalletWrapper {
    pub(crate) wallet: Arc<Mutex<RgbLibWallet>>,
    pub(crate) online: Online,
}

impl RgbLibWalletWrapper {
    pub(crate) fn new(wallet: Arc<Mutex<RgbLibWallet>>, online: Online) -> Self {
        RgbLibWalletWrapper { wallet, online }
    }

    pub(crate) fn get_rgb_wallet(&self) -> MutexGuard<'_, RgbLibWallet> {
        self.wallet.lock().unwrap()
    }

    pub(crate) fn abort_pending_vanilla_tx(&self, txid: String) -> Result<(), RgbLibError> {
        self.get_rgb_wallet().abort_pending_vanilla_tx(txid)
    }

    pub(crate) fn bitcoin_network(&self) -> BitcoinNetwork {
        self.get_rgb_wallet().get_wallet_data().bitcoin_network
    }

    pub(crate) fn blind_receive(
        &self,
        asset_id: Option<String>,
        assignment: Assignment,
        expiration_timestamp: u64,
        transport_endpoints: Vec<String>,
        min_confirmations: u8,
        encryption: Option<Encryption>,
    ) -> Result<ReceiveData, RgbLibError> {
        self.get_rgb_wallet().blind_receive(
            Some(self.online),
            asset_id,
            assignment,
            ReceiveAmountPolicy::Whatever,
            expiration_timestamp,
            transport_endpoints,
            min_confirmations,
            encryption,
            None,
        )
    }

    pub(crate) fn consume_fascia(
        &self,
        fascia: Fascia,
        witness_ord: Option<WitnessOrd>,
    ) -> Result<(), RgbLibError> {
        self.get_rgb_wallet().consume_fascia(fascia, witness_ord)
    }

    pub(crate) fn color_psbt_and_consume(
        &self,
        psbt_to_color: &mut BitcoinPsbt,
        coloring_info: ColoringInfo,
    ) -> Result<Vec<RgbTransfer>, RgbLibError> {
        self.get_rgb_wallet()
            .color_psbt_and_consume(psbt_to_color, coloring_info)
    }

    pub(crate) fn create_consigments(&self, psbt: String) -> Result<(), RgbLibError> {
        self.get_rgb_wallet().create_consignments(psbt)
    }

    pub(crate) fn create_utxos(
        &self,
        up_to: bool,
        num: u8,
        size: u32,
        fee_rate: u64,
        skip_sync: bool,
    ) -> Result<u8, RgbLibError> {
        self.get_rgb_wallet().create_utxos(
            self.online,
            up_to,
            Some(num),
            Some(size),
            fee_rate,
            skip_sync,
        )
    }

    pub(crate) fn fail_transfers(
        &self,
        batch_transfer_idx: Option<i32>,
        no_asset_only: bool,
        skip_sync: bool,
    ) -> Result<bool, RgbLibError> {
        self.get_rgb_wallet().fail_transfers(
            self.online,
            batch_transfer_idx,
            no_asset_only,
            skip_sync,
        )
    }

    pub(crate) fn get_address(&self) -> Result<String, RgbLibError> {
        self.get_rgb_wallet().get_address()
    }

    pub(crate) fn get_asset_balance(
        &self,
        contract_id: ContractId,
    ) -> Result<Balance, RgbLibError> {
        self.get_rgb_wallet()
            .get_asset_balance(contract_id.to_string())
    }

    pub(crate) fn get_asset_metadata(
        &self,
        contract_id: ContractId,
    ) -> Result<Metadata, RgbLibError> {
        self.get_rgb_wallet()
            .get_asset_metadata(contract_id.to_string())
    }

    pub(crate) fn get_btc_balance(&self, skip_sync: bool) -> Result<BtcBalance, RgbLibError> {
        let online = if skip_sync { None } else { Some(self.online) };
        self.get_rgb_wallet().get_btc_balance(online, skip_sync)
    }

    pub(crate) fn get_fee_estimation(&self, blocks: u16) -> Result<f64, RgbLibError> {
        self.get_rgb_wallet()
            .get_fee_estimation(self.online, blocks)
    }

    pub(crate) fn get_keys(&self) -> SinglesigKeys {
        self.get_rgb_wallet().get_keys()
    }

    pub(crate) fn get_media_dir(&self) -> PathBuf {
        self.get_rgb_wallet().get_media_dir()
    }

    pub(crate) fn get_send_consignment_path(&self, asset_id: &str, transfer_id: &str) -> PathBuf {
        self.get_rgb_wallet()
            .get_send_consignment_path(asset_id, transfer_id)
    }

    pub(crate) fn get_tx_height(&self, txid: String) -> Result<Option<u32>, RgbLibError> {
        self.get_rgb_wallet().get_tx_height(self.online, txid)
    }

    pub(crate) fn inflate(
        &self,
        asset_id: String,
        inflation_amounts: Vec<u64>,
        fee_rate: u64,
        min_confirmations: u8,
    ) -> Result<OperationResult, RgbLibError> {
        self.get_rgb_wallet().inflate(
            self.online,
            asset_id,
            inflation_amounts,
            fee_rate,
            min_confirmations,
        )
    }

    pub(crate) fn issue_asset_cfa(
        &self,
        name: String,
        details: Option<String>,
        precision: u8,
        amounts: Vec<u64>,
        file_path: Option<String>,
    ) -> Result<AssetCFA, RgbLibError> {
        self.get_rgb_wallet()
            .issue_asset_cfa(name, details, precision, amounts, file_path)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issue_asset_ifa(
        &self,
        ticker: Option<String>,
        name: String,
        precision: u8,
        amounts: Vec<u64>,
        inflation_amounts: Vec<u64>,
        reject_list_url: Option<String>,
        link_right: bool,
        linked_from_contract: Option<String>,
        skip_contract_checks: bool,
    ) -> Result<AssetIFA, RgbLibError> {
        self.get_rgb_wallet().issue_asset_ifa(
            ticker,
            name,
            precision,
            amounts,
            inflation_amounts,
            reject_list_url,
            link_right,
            linked_from_contract,
            skip_contract_checks,
        )
    }

    pub(crate) fn issue_asset_nia(
        &self,
        ticker: String,
        name: String,
        precision: u8,
        amounts: Vec<u64>,
    ) -> Result<AssetNIA, RgbLibError> {
        self.get_rgb_wallet()
            .issue_asset_nia(ticker, name, precision, amounts)
    }

    pub(crate) fn issue_asset_uda(
        &self,
        ticker: String,
        name: String,
        details: Option<String>,
        precision: u8,
        media_file_path: Option<String>,
        attachments_file_paths: Vec<String>,
    ) -> Result<AssetUDA, RgbLibError> {
        self.get_rgb_wallet().issue_asset_uda(
            ticker,
            name,
            details,
            precision,
            media_file_path,
            attachments_file_paths,
        )
    }

    pub(crate) fn link(
        &self,
        asset_id: String,
        linked_to_contract: String,
        fee_rate: u64,
        min_confirmations: u8,
        skip_contract_checks: bool,
    ) -> Result<OperationResult, RgbLibError> {
        self.get_rgb_wallet().link(
            self.online,
            asset_id,
            linked_to_contract,
            fee_rate,
            min_confirmations,
            skip_contract_checks,
        )
    }

    pub(crate) fn list_assets(
        &self,
        filter_asset_schemas: Vec<AssetSchema>,
    ) -> Result<Assets, RgbLibError> {
        self.get_rgb_wallet().list_assets(filter_asset_schemas)
    }

    pub(crate) fn list_asset_media(&self, asset_id: String) -> Result<HashSet<Media>, RgbLibError> {
        self.get_rgb_wallet().list_asset_media(asset_id)
    }

    pub(crate) fn list_transactions(
        &self,
        skip_sync: bool,
    ) -> Result<Vec<RgbLibTransaction>, RgbLibError> {
        let online = if skip_sync { None } else { Some(self.online) };
        self.get_rgb_wallet().list_transactions(online, skip_sync)
    }

    pub(crate) fn list_transfers(
        &self,
        asset_filter: AssetFilter,
        txid: Option<String>,
    ) -> Result<Vec<Transfer>, RgbLibError> {
        let scope = match txid {
            Some(txid) => TransferScope::Txid(txid),
            None => TransferScope::All,
        };
        self.get_rgb_wallet().list_transfers(asset_filter, scope)
    }

    pub(crate) fn list_unspents(
        &self,
        settled_only: bool,
        skip_sync: bool,
    ) -> Result<Vec<Unspent>, RgbLibError> {
        let online = if skip_sync { None } else { Some(self.online) };
        self.get_rgb_wallet()
            .list_unspents(online, settled_only, skip_sync)
    }

    pub(crate) fn provide_out_of_band_ack(
        &self,
        recipient_id: String,
    ) -> Result<Option<OperationResult>, RgbLibError> {
        self.get_rgb_wallet()
            .provide_out_of_band_ack(self.online, recipient_id)
    }

    pub(crate) fn provide_out_of_band_consignment(
        &self,
        consignment_path: String,
        media_file_paths: Vec<String>,
    ) -> Result<HashMap<i32, RefreshedTransfer>, RgbLibError> {
        self.get_rgb_wallet().provide_out_of_band_consignment(
            self.online,
            consignment_path,
            media_file_paths,
        )
    }

    pub(crate) fn refresh(
        &self,
        asset_id: Option<String>,
        filter: Vec<RefreshFilter>,
        skip_sync: bool,
    ) -> Result<RefreshResult, RgbLibError> {
        self.get_rgb_wallet()
            .refresh(self.online, asset_id, filter, skip_sync)
    }

    pub(crate) fn save_new_asset(
        &self,
        consignment: RgbTransfer,
        offchain_txid: String,
    ) -> Result<(), RgbLibError> {
        self.get_rgb_wallet()
            .save_new_asset(self.online, consignment, offchain_txid)
    }

    pub(crate) fn send(
        &self,
        recipient_map: HashMap<String, Vec<Recipient>>,
        donation: bool,
        fee_rate: u64,
        min_confirmations: u8,
        expiration_timestamp: u64,
        sender_transport_endpoint: Option<String>,
    ) -> Result<OperationResult, RgbLibError> {
        self.get_rgb_wallet().send(
            self.online,
            recipient_map,
            donation,
            fee_rate,
            min_confirmations,
            expiration_timestamp,
            sender_transport_endpoint,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_begin(
        &self,
        recipient_map: HashMap<String, Vec<Recipient>>,
        donation: bool,
        fee_rate: u64,
        min_confirmations: u8,
        expiration_timestamp: u64,
        sender_transport_endpoint: Option<String>,
        dry_run: bool,
    ) -> Result<SendBeginResult, RgbLibError> {
        self.get_rgb_wallet().send_begin(
            self.online,
            recipient_map,
            donation,
            fee_rate,
            min_confirmations,
            expiration_timestamp,
            sender_transport_endpoint,
            dry_run,
        )
    }

    pub(crate) fn send_btc(
        &self,
        address: String,
        amount: u64,
        fee_rate: u64,
        skip_sync: bool,
    ) -> Result<String, RgbLibError> {
        self.get_rgb_wallet()
            .send_btc(self.online, address, amount, fee_rate, skip_sync)
    }

    pub(crate) fn send_btc_begin(
        &self,
        address: String,
        amount: u64,
        fee_rate: u64,
        dry_run: bool,
    ) -> Result<String, RgbLibError> {
        self.get_rgb_wallet()
            .send_btc_begin(self.online, address, amount, fee_rate, false, dry_run)
    }

    pub(crate) fn send_btc_end(&self, signed_psbt: String) -> Result<String, RgbLibError> {
        self.get_rgb_wallet().send_btc_end(self.online, signed_psbt)
    }

    pub(crate) fn send_end_db_update_only(
        &self,
        signed_psbt: String,
    ) -> Result<OperationResult, RgbLibError> {
        self.get_rgb_wallet()
            .send_end_db_update_only(self.online, signed_psbt)
    }

    pub(crate) fn sign_psbt(&self, unsigned_psbt: String) -> Result<String, RgbLibError> {
        self.get_rgb_wallet().sign_psbt(unsigned_psbt, None)
    }

    pub(crate) fn sync(&self, options: SyncOptions) -> Result<(), RgbLibError> {
        self.get_rgb_wallet().sync(self.online, options)
    }

    pub(crate) fn update_witnesses(
        &self,
        after_height: u32,
        force_witnesses: Vec<RgbTxid>,
    ) -> Result<UpdateRes, RgbLibError> {
        self.get_rgb_wallet()
            .update_witnesses(self.online, after_height, force_witnesses)
    }

    pub(crate) fn upsert_witness(
        &self,
        witness_id: RgbTxid,
        witness_ord: WitnessOrd,
    ) -> Result<(), RgbLibError> {
        self.get_rgb_wallet()
            .upsert_witness(witness_id, witness_ord)
    }

    pub(crate) fn witness_receive(
        &self,
        asset_id: Option<String>,
        assignment: Assignment,
        expiration_timestamp: u64,
        transport_endpoints: Vec<String>,
        min_confirmations: u8,
        encryption: Option<Encryption>,
    ) -> Result<ReceiveData, RgbLibError> {
        self.get_rgb_wallet().witness_receive(
            Some(self.online),
            asset_id,
            assignment,
            ReceiveAmountPolicy::Whatever,
            expiration_timestamp,
            transport_endpoints,
            min_confirmations,
            encryption,
            None,
            None,
        )
    }
}

impl ChangeDestinationSource for RgbLibWalletWrapper {
    fn get_change_destination_script<'a>(&'a self) -> AsyncResult<'a, ScriptBuf, ()> {
        Box::pin(async move {
            let address = self.get_address().map_err(|e| {
                tracing::error!("cannot get a change address to sweep outputs, will retry: {e}");
            })?;
            Ok(Address::from_str(&address)
                .unwrap()
                .assume_checked()
                .script_pubkey())
        })
    }
}

impl WalletSource for RgbLibWalletWrapper {
    fn list_confirmed_utxos<'a>(&'a self) -> AsyncResult<'a, Vec<Utxo>, ()> {
        Box::pin(async move {
            let network: Network = self.bitcoin_network().into();
            let mut wallet = self.wallet.lock().unwrap();
            let unspents = wallet
                .list_unspents_vanilla(self.online, 1, false)
                .map_err(|e| {
                    tracing::error!(
                        "cannot list the wallet UTXOs to bump a transaction fee, will retry: {e}"
                    );
                })?;
            Ok(unspents.iter().filter_map(|u| {
            let script = u.txout.script_pubkey.clone().into_boxed_script();
            let address = Address::from_script(&script, network).unwrap();
            let outpoint = OutPoint::from_str(&u.outpoint.to_string()).unwrap();
            let value = u.txout.value;
            match address.witness_program() {
                Some(prog) if prog.is_p2wpkh() => {
                    WPubkeyHash::from_slice(prog.program().as_bytes())
                        .map(|wpkh| Utxo::new_v0_p2wpkh(outpoint, value, &wpkh))
                        .ok()
                },
                Some(prog) if prog.is_p2tr() => {
                    // TODO: Add `Utxo::new_v1_p2tr` upstream.
                    XOnlyPublicKey::from_slice(prog.program().as_bytes())
                        .map(|_| Utxo {
                            outpoint,
                            output: TxOut {
                                value,
                                script_pubkey: ScriptBuf::new_witness_program(&prog),
                            },
                            #[allow(clippy::identity_op)]
                            satisfaction_weight: 1 /* empty script_sig */ * WITNESS_SCALE_FACTOR as u64 +
                                1 /* witness items */ + 1 /* schnorr sig len */ + 64, /* schnorr sig */
                        })
                        .ok()
                },
                _ => None,
            }
        })
        .collect())
        })
    }

    fn get_change_script<'a>(&'a self) -> AsyncResult<'a, ScriptBuf, ()> {
        Box::pin(async move {
            let address = self.wallet.lock().unwrap().get_address().map_err(|e| {
                tracing::error!(
                    "cannot get a change address to bump a transaction fee, will retry: {e}"
                );
            })?;
            Ok(Address::from_str(&address)
                .unwrap()
                .assume_checked()
                .script_pubkey())
        })
    }

    fn sign_psbt<'a>(&'a self, tx: Psbt) -> AsyncResult<'a, Transaction, ()> {
        Box::pin(async move {
            let sign_options = SignOptions {
                trust_witness_utxo: true,
                ..Default::default()
            };
            let signed = self
                .wallet
                .lock()
                .unwrap()
                .sign_psbt(tx.to_string(), Some(sign_options))
                .unwrap();
            Ok(Psbt::from_str(&signed).unwrap().extract_tx().unwrap())
        })
    }
}

pub(crate) async fn check_rgb_proxy_endpoint(proxy_endpoint: &str) -> Result<(), APIError> {
    let proxy_url = TransportEndpoint::new(proxy_endpoint.to_string())?.endpoint;
    tokio::task::spawn_blocking(move || check_proxy_url(&proxy_url))
        .await
        .unwrap()?;
    Ok(())
}

pub(crate) fn get_rgb_channel_info_optional(
    channel_id: &ChannelId,
    ldk_data_dir: &Path,
    pending: bool,
) -> Option<(RgbInfo, PathBuf)> {
    if !is_channel_rgb(channel_id, ldk_data_dir) {
        return None;
    }
    let info_file_path =
        get_rgb_channel_info_path(&channel_id.0.as_hex().to_string(), ldk_data_dir, pending);
    let rgb_info = parse_rgb_channel_info(&info_file_path);
    Some((rgb_info, info_file_path))
}
