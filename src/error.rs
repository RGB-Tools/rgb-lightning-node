use amplify::s;
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
#[cfg(feature = "block-sync")]
use rgb_lib::BitcoinNetwork;
use rgb_lib::Error as RgbLibError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct APIErrorResponse {
    pub(crate) error: String,
    pub(crate) code: u16,
    pub(crate) name: String,
}

/// The error variants returned by APIs
#[derive(Debug, thiserror::Error)]
pub enum APIError {
    #[error("Allocations already available")]
    AllocationsAlreadyAvailable,

    #[error("Node has already been initialized")]
    AlreadyInitialized,

    #[error("Anchor outputs are required for RGB channels")]
    AnchorsRequired,

    #[error("Node has already been unlocked")]
    AlreadyUnlocked,

    #[error("Authentication is disabled")]
    AuthenticationDisabled,

    #[error("Batch transfer not found")]
    BatchTransferNotFound,

    #[error("Cannot close channel")]
    CannotCloseChannel(String),

    #[error("Cannot estimate fees")]
    CannotEstimateFees,

    #[error("Batch transfer cannot be set to failed status")]
    CannotFailBatchTransfer,

    #[error("An asset cannot be linked to itself")]
    CannotLinkToItself,

    #[error("Cannot provide out-of-band ACK: {0}")]
    CannotProvideOutOfBandAck(String),

    #[error("Cannot provide out-of-band consignment: {0}")]
    CannotProvideOutOfBandConsignment(String),

    #[error("Cannot use {0} schema on mainnet")]
    CannotUseSchemaOnMainnet(String),

    #[error("Cannot call other APIs while node is changing state")]
    ChangingState,

    #[error("Consignment file is empty")]
    ConsignmentFileEmpty,

    #[error("Consignment file has not been provided")]
    ConsignmentFileNotProvided,

    #[error("Consignment not found")]
    ConsignmentNotFound,

    #[error("Consignment rejected by the reject list of its asset, rejected opouts: {0}")]
    ConsignmentRejected(String),

    #[error("The stored mnemonic is corrupted: {0}")]
    CorruptedMnemonic(String),

    #[error("Another payment for this invoice is already in status {0}")]
    DuplicatePayment(String),

    #[error("EVM chain ID mismatch: expected chain ID {0}, the RPC endpoint is on chain ID {1}")]
    EvmChainIdMismatch(u64, u64),

    #[error("The swap offer has expired")]
    ExpiredSwapOffer,

    #[error("Failed to sync BDK: {0}")]
    FailedBdkSync(String),

    #[cfg(feature = "block-sync")]
    #[error("Failed to connect to bitcoind client: {0}")]
    FailedBitcoindConnection(String),

    #[error("Failed broadcast: {0}")]
    FailedBroadcast(String),

    #[error("Failed closing channel: {0}")]
    FailedClosingChannel(String),

    #[error("Failed to create invoice: {0}")]
    FailedInvoiceCreation(String),

    #[error("Failed to issue asset: {0}")]
    FailedIssuingAsset(String),

    #[error("Unable to create keys seed file {0}: {1}")]
    FailedKeysCreation(String, String),

    #[error("Failed to open channel: {0}")]
    FailedOpenChannel(String),

    #[error("Failed payment: {0}")]
    FailedPayment(String),

    #[error("Failed to connect to peer")]
    FailedPeerConnection,

    #[error("Failed to disconnect to peer: {0}")]
    FailedPeerDisconnection(String),

    #[error("Failed to send onion message: {0}")]
    FailedSendingOnionMessage(String),

    #[error("For an RGB operation both the asset ID and amount are necessary")]
    IncompleteRGBInfo,

    #[error("Not enough assets")]
    InsufficientAssets,

    #[error("Insufficient capacity to cover the commitment transaction fees ({0} sat)")]
    InsufficientCapacity(u64),

    #[error("Not enough funds, missing {0} sats")]
    InsufficientFunds(u64),

    #[error("Invalid address: {0}")]
    InvalidAddress(String),

    #[error("Invalid amount: {0}")]
    InvalidAmount(String),

    #[error("Invalid announce addresses: {0}")]
    InvalidAnnounceAddresses(String),

    #[error("Invalid announce alias: {0}")]
    InvalidAnnounceAlias(String),

    #[error("Invalid asset ID: {0}")]
    InvalidAssetID(String),

    #[error("Invalid assignment")]
    InvalidAssignment,

    #[error("Invalid attachments: {0}")]
    InvalidAttachments(String),

    #[error("Invalid backup path")]
    InvalidBackupPath,

    #[error("Invalid Biscuit token")]
    InvalidBiscuitToken,

    #[error("Invalid channel ID")]
    InvalidChannelID,

    #[error("Invalid consignment")]
    InvalidConsignment,

    #[error("Invalid description: {0}")]
    InvalidDescription(String),

    #[error("Invalid description hash: {0}")]
    InvalidDescriptionHash(String),

    #[error("Invalid details: {0}")]
    InvalidDetails(String),

    #[error("Trying to request fee estimation for an invalid block number")]
    InvalidEstimationBlocks,

    #[error("Invalid EVM chain: {0}")]
    InvalidEvmChain(String),

    #[error("Invalid EVM contract address: {0}")]
    InvalidEvmContractAddress(String),

    #[error("Invalid EVM RPC URL: {0}")]
    InvalidEvmRpcUrl(String),

    #[error("Invalid expiration")]
    InvalidExpiration,

    #[error("Invalid fee rate: {0}")]
    InvalidFeeRate(String),

    #[error("Invalid indexer: {0}")]
    InvalidIndexer(String),

    #[error("Invalid invoice: {0}")]
    InvalidInvoice(String),

    #[error("Contract {0} cannot be linked: {1}")]
    InvalidLinkedContract(String, String),

    #[error("Invalid media digest")]
    InvalidMediaDigest,

    #[error("Invalid mnemonic: {0}")]
    InvalidMnemonic(String),

    #[error("Invalid name: {0}")]
    InvalidName(String),

    #[error("Invalid node IDs: {0}")]
    InvalidNodeIds(String),

    #[error("Invalid onion data: {0}")]
    InvalidOnionData(String),

    #[error("Invalid payment hash: {0}")]
    InvalidPaymentHash(String),

    #[error("Invalid payment secret")]
    InvalidPaymentSecret,

    #[error("Invalid password: {0}")]
    InvalidPassword(String),

    #[error("Invalid peer info: {0}")]
    InvalidPeerInfo(String),

    #[error("Invalid precision: {0}")]
    InvalidPrecision(String),

    #[error("Invalid proxy protocol version: {0}")]
    InvalidProxyProtocol(String),

    #[error("Invalid pubkey")]
    InvalidPubkey,

    #[error("The provided recipient data is invalid: {0}")]
    InvalidRecipientData(String),

    #[error("The provided recipient ID is neither a blinded UTXO or a script")]
    InvalidRecipientID,

    #[error("The provided recipient map is invalid")]
    InvalidRecipientMap,

    #[error("The provided recipient ID is for a different network than the wallet's one")]
    InvalidRecipientNetwork,

    #[error("Invalid reject list: {0}")]
    InvalidRejectList(String),

    #[error("Invalid reject list URL: {0}")]
    InvalidRejectListUrl(String),

    #[error("Invalid request: {0}")]
    InvalidRequest(String),

    #[error("Invalid RGB public key: {0}")]
    InvalidRgbPubkey(String),

    #[error("Invalid swap: {0}")]
    InvalidSwap(String),

    #[error("Invalid swap string '{0}': {1}")]
    InvalidSwapString(String, String),

    #[error("Invalid ticker: {0}")]
    InvalidTicker(String),

    #[error("Invalid tlv type: {0}")]
    InvalidTlvType(String),

    #[error("Invalid transport endpoint: {0}")]
    InvalidTransportEndpoint(String),

    #[error("Invalid transport endpoints: {0}")]
    InvalidTransportEndpoints(String),

    #[error("Invalid txid: {0}")]
    InvalidTxid(String),

    #[error("Invoice expired")]
    InvoiceExpired,

    #[error("IO error: {0}")]
    IO(#[from] std::io::Error),

    #[error("Node is locked (hint: call unlock)")]
    LockedNode,

    #[error("Media file is empty")]
    MediaFileEmpty,

    #[error("Media file has not been provided")]
    MediaFileNotProvided,

    #[error("Max fee exceeded for transfer with TXID: {0}")]
    MaxFeeExceeded(String),

    #[error("Min fee not met for transfer with TXID: {0}")]
    MinFeeNotMet(String),

    #[error("Unable to find payment preimage, be sure you've provided the correct swap info")]
    MissingSwapPaymentPreimage,

    #[error("Network error: {0}")]
    Network(String),

    #[cfg(feature = "block-sync")]
    #[error("The network of the given bitcoind ({0}) doesn't match the node's chain ({1})")]
    NetworkMismatch(String, BitcoinNetwork),

    #[error("No uncolored UTXOs are available (hint: call createutxos)")]
    NoAvailableUtxos,

    #[error("No EVM RPC URL configured for chain ID {0} (hint: set evm_chains when unlocking)")]
    NoEvmRpcUrl(u64),

    #[error("No route found")]
    NoRoute,

    #[error("Wallet has not been initialized (hint: call init)")]
    NotInitialized,

    #[error("No valid transport endpoint found")]
    NoValidTransportEndpoint,

    #[error("Output below the dust limit")]
    OutputBelowDustLimit,

    #[error("Payment not found: {0}")]
    PaymentNotFound(String),

    #[error("Recipient ID already used")]
    RecipientIDAlreadyUsed,

    #[error("Swap not found: {0}")]
    SwapNotFound(String),

    #[error("Temporary channel ID already used")]
    TemporaryChannelIdAlreadyUsed,

    #[error("Unexpected error: {0}")]
    Unexpected(String),

    #[error("Unknown channel ID")]
    UnknownChannelId,

    #[error("Unknown RGB contract ID")]
    UnknownContractId,

    #[error("Unknown LN invoice")]
    UnknownLNInvoice,

    #[error("Contract {0} is not known to the node")]
    UnknownLinkedContract(String),

    #[error("Unknown temporary channel ID")]
    UnknownTemporaryChannelId,

    #[error("Node is unlocked (hint: call lock)")]
    UnlockedNode,

    #[error("The provided backup has an unsupported version: {version}")]
    UnsupportedBackupVersion { version: String },

    #[error("Inflation is not supported by schema {0}")]
    UnsupportedInflation(String),

    #[error("Layer 1 {0} is not supported")]
    UnsupportedLayer1(String),

    #[error("Link is not supported by schema {0}")]
    UnsupportedLink(String),

    #[error("Schema {0} is not supported")]
    UnsupportedSchema(String),

    #[error("Transport type is not supported")]
    UnsupportedTransportType,

    #[error(
        "The RGB wallet is already open (hint: check that nothing else is using its directory)"
    )]
    WalletAlreadyOpen,

    #[error("The provided password is incorrect")]
    WrongPassword,
}

pub(crate) fn error_name(e: &impl std::error::Error) -> String {
    format!("{e:?}")
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

impl APIError {
    pub(crate) fn name(&self) -> String {
        error_name(self)
    }
}

impl From<axum::extract::rejection::JsonRejection> for APIError {
    fn from(err: axum::extract::rejection::JsonRejection) -> Self {
        APIError::InvalidRequest(err.to_string())
    }
}

impl From<axum::extract::multipart::MultipartRejection> for APIError {
    fn from(err: axum::extract::multipart::MultipartRejection) -> Self {
        APIError::InvalidRequest(err.to_string())
    }
}

impl From<RgbLibError> for APIError {
    fn from(error: RgbLibError) -> Self {
        match error {
            RgbLibError::AllocationsAlreadyAvailable => APIError::AllocationsAlreadyAvailable,
            RgbLibError::AssetNotFound { .. } => APIError::UnknownContractId,
            RgbLibError::BatchTransferNotFound { .. } => APIError::BatchTransferNotFound,
            RgbLibError::CannotEstimateFees => APIError::CannotEstimateFees,
            RgbLibError::CannotFailBatchTransfer => APIError::CannotFailBatchTransfer,
            RgbLibError::CannotLinkToItself => APIError::CannotLinkToItself,
            RgbLibError::CannotProvideOutOfBandAck { details } => {
                APIError::CannotProvideOutOfBandAck(details)
            }
            RgbLibError::CannotProvideOutOfBandConsignment { details } => {
                APIError::CannotProvideOutOfBandConsignment(details)
            }
            RgbLibError::CannotUseSchemaOnMainnet { asset_schema } => {
                APIError::CannotUseSchemaOnMainnet(format!("{asset_schema}"))
            }
            RgbLibError::ConsignmentRejected { opouts } => {
                APIError::ConsignmentRejected(opouts.join(", "))
            }
            RgbLibError::EmptyFile { .. } => APIError::MediaFileEmpty,
            RgbLibError::EvmChainIdMismatch { expected, actual } => {
                APIError::EvmChainIdMismatch(expected, actual)
            }
            RgbLibError::ExpirationInvalid => APIError::InvalidExpiration,
            RgbLibError::FailedBdkSync { details } => APIError::FailedBdkSync(details),
            RgbLibError::FailedBroadcast { details } => APIError::FailedBroadcast(details),
            RgbLibError::FailedIssuance { details } => APIError::FailedIssuingAsset(details),
            RgbLibError::IO { details } => {
                APIError::IO(std::io::Error::other(format!("rgb-lib err: {details}")))
            }
            RgbLibError::Inconsistency { details } => {
                APIError::Unexpected(format!("rgb-lib inconsistency detected: {details}"))
            }
            RgbLibError::Indexer { details } => {
                APIError::Network(format!("indexer err: {details}"))
            }
            RgbLibError::InsufficientAllocationSlots => APIError::NoAvailableUtxos,
            RgbLibError::InsufficientAssignments { .. } => APIError::InsufficientAssets,
            RgbLibError::InsufficientBitcoins { needed, available } => {
                APIError::InsufficientFunds(needed - available)
            }
            RgbLibError::InvalidAddress { details } => APIError::InvalidAddress(details),
            RgbLibError::InvalidAmountZero => APIError::InvalidAmount(s!("0")),
            RgbLibError::InvalidAssignment => APIError::InvalidAssignment,
            RgbLibError::InvalidAttachments { details } => APIError::InvalidAttachments(details),
            RgbLibError::InvalidContractId { contract_id } => APIError::InvalidAssetID(contract_id),
            RgbLibError::InvalidDetails { details } => APIError::InvalidDetails(details),
            RgbLibError::InvalidElectrum { details } => APIError::InvalidIndexer(details),
            RgbLibError::InvalidEstimationBlocks => APIError::InvalidEstimationBlocks,
            RgbLibError::InvalidEvmChain { details } => APIError::InvalidEvmChain(details),
            RgbLibError::InvalidEvmContractAddress { details } => {
                APIError::InvalidEvmContractAddress(details)
            }
            RgbLibError::InvalidEvmRpcUrl { details } => APIError::InvalidEvmRpcUrl(details),
            RgbLibError::InvalidExpiration => APIError::InvalidExpiration,
            RgbLibError::InvalidFeeRate { details } => APIError::InvalidFeeRate(details),
            RgbLibError::InvalidFilePath { .. } => APIError::MediaFileNotProvided,
            RgbLibError::InvalidIndexer { details } => APIError::InvalidIndexer(details),
            RgbLibError::InvalidInvoice { details } => APIError::InvalidInvoice(details),
            RgbLibError::InvalidLinkedContract {
                contract_id,
                details,
            } => APIError::InvalidLinkedContract(contract_id, details),
            RgbLibError::InvalidName { details } => APIError::InvalidName(details),
            RgbLibError::InvalidPrecision { details } => APIError::InvalidPrecision(details),
            RgbLibError::InvalidPubkey { details } => APIError::InvalidRgbPubkey(details),
            RgbLibError::InvalidProxyProtocol { version } => {
                APIError::InvalidProxyProtocol(version)
            }
            RgbLibError::InvalidRecipientData { details } => {
                APIError::InvalidRecipientData(details)
            }
            RgbLibError::InvalidRecipientID => APIError::InvalidRecipientID,
            RgbLibError::InvalidRecipientMap => APIError::InvalidRecipientMap,
            RgbLibError::InvalidRecipientNetwork => APIError::InvalidRecipientNetwork,
            RgbLibError::InvalidRejectList { details } => APIError::InvalidRejectList(details),
            RgbLibError::InvalidRejectListUrl { details } => {
                APIError::InvalidRejectListUrl(details)
            }
            RgbLibError::InvalidTicker { details } => APIError::InvalidTicker(details),
            RgbLibError::InvalidTransportEndpoint { details } => {
                APIError::InvalidTransportEndpoint(details)
            }
            RgbLibError::InvalidTransportEndpoints { details } => {
                APIError::InvalidTransportEndpoints(details)
            }
            RgbLibError::InvoiceExpired => APIError::InvoiceExpired,
            RgbLibError::MaxFeeExceeded { txid } => APIError::MaxFeeExceeded(txid),
            RgbLibError::MinFeeNotMet { txid } => APIError::MinFeeNotMet(txid),
            RgbLibError::Network { details } => APIError::Network(details),
            RgbLibError::NoEvmRpcUrl { chain_id } => APIError::NoEvmRpcUrl(chain_id),
            RgbLibError::NoInflationAmounts => {
                APIError::InvalidAmount(s!("inflation request with no amounts or zero amounts"))
            }
            RgbLibError::NoIssuanceAmounts => {
                APIError::InvalidAmount(s!("issuance request with no provided amounts"))
            }
            RgbLibError::NoValidTransportEndpoint => APIError::NoValidTransportEndpoint,
            RgbLibError::OutputBelowDustLimit => APIError::OutputBelowDustLimit,
            RgbLibError::Proxy { details } => APIError::Network(format!("proxy err: {details}")),
            RgbLibError::RecipientIDAlreadyUsed => APIError::RecipientIDAlreadyUsed,
            RgbLibError::RejectListService { details } => {
                APIError::Network(format!("reject list service err: {details}"))
            }
            RgbLibError::TooHighInflationAmounts => {
                APIError::InvalidAmount(s!("inflation amount exceeds the max possible supply"))
            }
            RgbLibError::TooHighIssuanceAmounts => {
                APIError::InvalidAmount(s!("trying to issue too many assets"))
            }
            RgbLibError::UnsupportedInflation { asset_schema } => {
                APIError::UnsupportedInflation(format!("{asset_schema}"))
            }
            RgbLibError::UnsupportedLayer1 { layer_1 } => APIError::UnsupportedLayer1(layer_1),
            RgbLibError::UnsupportedLink { asset_schema } => {
                APIError::UnsupportedLink(format!("{asset_schema}"))
            }
            RgbLibError::UnsupportedSchema { asset_schema } => {
                APIError::UnsupportedSchema(format!("{asset_schema}"))
            }
            RgbLibError::UnknownLinkedContract { contract_id } => {
                APIError::UnknownLinkedContract(contract_id)
            }
            RgbLibError::UnsupportedTransportType => APIError::UnsupportedTransportType,
            RgbLibError::WalletAlreadyOpen { .. } => APIError::WalletAlreadyOpen,
            _ => {
                tracing::debug!("Unexpected rgb-lib error: {error:?}");
                APIError::Unexpected(format!("Unmapped rgb-lib error: {error:?}"))
            }
        }
    }
}

impl APIError {
    fn status_code(&self) -> StatusCode {
        match self {
            APIError::CorruptedMnemonic(_)
            | APIError::FailedClosingChannel(_)
            | APIError::FailedInvoiceCreation(_)
            | APIError::FailedIssuingAsset(_)
            | APIError::FailedKeysCreation(_, _)
            | APIError::FailedOpenChannel(_)
            | APIError::FailedPayment(_)
            | APIError::FailedPeerDisconnection(_)
            | APIError::FailedSendingOnionMessage(_)
            | APIError::IO(_)
            | APIError::Unexpected(_) => StatusCode::INTERNAL_SERVER_ERROR,
            APIError::AnchorsRequired
            | APIError::CannotLinkToItself
            | APIError::CannotProvideOutOfBandAck(_)
            | APIError::CannotProvideOutOfBandConsignment(_)
            | APIError::ConsignmentFileEmpty
            | APIError::ConsignmentFileNotProvided
            | APIError::ConsignmentNotFound
            | APIError::ExpiredSwapOffer
            | APIError::IncompleteRGBInfo
            | APIError::InvalidAddress(_)
            | APIError::InvalidAmount(_)
            | APIError::InvalidAnnounceAddresses(_)
            | APIError::InvalidAnnounceAlias(_)
            | APIError::InvalidAssetID(_)
            | APIError::InvalidAssignment
            | APIError::InvalidAttachments(_)
            | APIError::InvalidBackupPath
            | APIError::InvalidBiscuitToken
            | APIError::InvalidChannelID
            | APIError::InvalidConsignment
            | APIError::InvalidDescription(_)
            | APIError::InvalidDescriptionHash(_)
            | APIError::InvalidDetails(_)
            | APIError::InvalidEstimationBlocks
            | APIError::InvalidEvmChain(_)
            | APIError::InvalidExpiration
            | APIError::InvalidFeeRate(_)
            | APIError::InvalidInvoice(_)
            | APIError::InvalidMediaDigest
            | APIError::InvalidMnemonic(_)
            | APIError::InvalidName(_)
            | APIError::InvalidNodeIds(_)
            | APIError::InvalidOnionData(_)
            | APIError::InvalidPassword(_)
            | APIError::InvalidPaymentHash(_)
            | APIError::InvalidPaymentSecret
            | APIError::InvalidPeerInfo(_)
            | APIError::InvalidPrecision(_)
            | APIError::InvalidPubkey
            | APIError::InvalidRecipientData(_)
            | APIError::InvalidRecipientID
            | APIError::InvalidRecipientMap
            | APIError::InvalidRecipientNetwork
            | APIError::InvalidRequest(_)
            | APIError::InvalidRgbPubkey(_)
            | APIError::InvalidSwap(_)
            | APIError::InvalidSwapString(_, _)
            | APIError::InvalidTicker(_)
            | APIError::InvalidTlvType(_)
            | APIError::InvalidTransportEndpoint(_)
            | APIError::InvalidTransportEndpoints(_)
            | APIError::InvalidTxid(_)
            | APIError::InvalidEvmContractAddress(_)
            | APIError::InvalidRejectListUrl(_)
            | APIError::InvoiceExpired
            | APIError::MediaFileEmpty
            | APIError::MediaFileNotProvided
            | APIError::MissingSwapPaymentPreimage
            | APIError::OutputBelowDustLimit
            | APIError::UnsupportedBackupVersion { .. } => StatusCode::BAD_REQUEST,
            APIError::WrongPassword => StatusCode::UNAUTHORIZED,
            APIError::AllocationsAlreadyAvailable
            | APIError::AlreadyInitialized
            | APIError::AlreadyUnlocked
            | APIError::AuthenticationDisabled
            | APIError::BatchTransferNotFound
            | APIError::CannotCloseChannel(_)
            | APIError::CannotEstimateFees
            | APIError::CannotFailBatchTransfer
            | APIError::CannotUseSchemaOnMainnet(_)
            | APIError::ChangingState
            | APIError::ConsignmentRejected(_)
            | APIError::DuplicatePayment(_)
            | APIError::EvmChainIdMismatch(_, _)
            | APIError::FailedBdkSync(_)
            | APIError::FailedBroadcast(_)
            | APIError::FailedPeerConnection
            | APIError::InsufficientAssets
            | APIError::InsufficientCapacity(_)
            | APIError::InsufficientFunds(_)
            | APIError::InvalidEvmRpcUrl(_)
            | APIError::InvalidIndexer(_)
            | APIError::InvalidLinkedContract(_, _)
            | APIError::InvalidProxyProtocol(_)
            | APIError::LockedNode
            | APIError::MaxFeeExceeded(_)
            | APIError::MinFeeNotMet(_)
            | APIError::NoAvailableUtxos
            | APIError::NoEvmRpcUrl(_)
            | APIError::NoRoute
            | APIError::NotInitialized
            | APIError::PaymentNotFound(_)
            | APIError::RecipientIDAlreadyUsed
            | APIError::SwapNotFound(_)
            | APIError::TemporaryChannelIdAlreadyUsed
            | APIError::UnknownChannelId
            | APIError::UnknownContractId
            | APIError::UnknownLNInvoice
            | APIError::UnknownLinkedContract(_)
            | APIError::UnknownTemporaryChannelId
            | APIError::UnlockedNode
            | APIError::UnsupportedInflation(_)
            | APIError::UnsupportedLayer1(_)
            | APIError::UnsupportedLink(_)
            | APIError::UnsupportedSchema(_)
            | APIError::UnsupportedTransportType
            | APIError::WalletAlreadyOpen => StatusCode::FORBIDDEN,
            #[cfg(feature = "block-sync")]
            APIError::FailedBitcoindConnection(_) | APIError::NetworkMismatch(_, _) => {
                StatusCode::FORBIDDEN
            }
            APIError::InvalidRejectList(_)
            | APIError::Network(_)
            | APIError::NoValidTransportEndpoint => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

impl IntoResponse for APIError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let error = self.to_string().replace("\n", " ");
        let name = self.name();

        tracing::error!("APIError: {error}");

        let body = Json(APIErrorResponse {
            error,
            code: status.as_u16(),
            name,
        });

        (status, body).into_response()
    }
}

/// The error variants returned by the app
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("The provided authentication args are invalid")]
    InvalidAuthenticationArgs,

    #[error("The revoked tokens file contains an invalid entry")]
    InvalidRevokedTokensFile,

    #[error("The provided root public key is invalid")]
    InvalidRootKey,

    #[error("IO error: {0}")]
    IO(#[from] std::io::Error),

    #[error("Port {0} is unavailable")]
    UnavailablePort(u16),
}

/// The error variants returned by the authentication checks
#[derive(Debug)]
pub enum AuthError {
    Unauthorized,
    Forbidden,
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        match self {
            AuthError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                Json(APIErrorResponse {
                    code: StatusCode::UNAUTHORIZED.as_u16(),
                    error: s!("Missing or invalid credentials"),
                    name: s!("Unauthorized"),
                }),
            )
                .into_response(),
            AuthError::Forbidden => (
                StatusCode::FORBIDDEN,
                Json(APIErrorResponse {
                    code: StatusCode::FORBIDDEN.as_u16(),
                    error: s!("You don't have access to this resource"),
                    name: s!("Forbidden"),
                }),
            )
                .into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use rgb_lib::AssetSchema;

    use super::*;

    // rgb-lib errors caused by the request are reported as client errors, not as unexpected ones
    #[test]
    fn rgb_lib_request_errors_are_client_errors() {
        let errors = [
            RgbLibError::InvalidLinkedContract {
                contract_id: s!("contract"),
                details: s!("details"),
            },
            RgbLibError::UnknownLinkedContract {
                contract_id: s!("contract"),
            },
            RgbLibError::InvalidPubkey {
                details: s!("details"),
            },
            RgbLibError::InvoiceExpired,
            RgbLibError::InvalidExpiration,
            RgbLibError::ExpirationInvalid,
            RgbLibError::ConsignmentRejected {
                opouts: vec![s!("opout")],
            },
            RgbLibError::WalletAlreadyOpen { path: s!("path") },
            RgbLibError::InvalidRejectListUrl {
                details: s!("details"),
            },
            RgbLibError::CannotUseSchemaOnMainnet {
                asset_schema: AssetSchema::Ifa,
            },
            RgbLibError::InvalidEvmContractAddress {
                details: s!("details"),
            },
        ];
        for error in errors {
            let name = format!("{error:?}");
            let status = APIError::from(error).status_code();
            assert!(status.is_client_error(), "{name} is reported as {status}");
        }
    }

    // an invoice that expired and an expiration that can't be used are both wrong requests
    #[test]
    fn rgb_lib_expiration_errors_are_bad_requests() {
        let errors = [
            RgbLibError::InvoiceExpired,
            RgbLibError::InvalidExpiration,
            RgbLibError::ExpirationInvalid,
        ];
        for error in errors {
            let name = format!("{error:?}");
            let status = APIError::from(error).status_code();
            assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
        }
    }

    // a reject list that can't be read, or that its source reports wrongly, is a failure of the
    // service publishing it, not of the node
    #[test]
    fn rgb_lib_reject_list_errors_are_service_errors() {
        let errors = [
            RgbLibError::RejectListService {
                details: s!("details"),
            },
            RgbLibError::InvalidRejectList {
                details: s!("details"),
            },
        ];
        for error in errors {
            let name = format!("{error:?}");
            let status = APIError::from(error).status_code();
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{name}");
        }
    }

    // rgb-lib reports an invalid public key of its own (e.g. the one of a recipient) with the
    // reason, which is not the error for an invalid LN node public key
    #[test]
    fn rgb_lib_invalid_pubkey() {
        let error = APIError::from(RgbLibError::InvalidPubkey {
            details: s!("missing recipient public key"),
        });
        assert_eq!(error.name(), "InvalidRgbPubkey");
        assert_eq!(
            error.to_string(),
            "Invalid RGB public key: missing recipient public key"
        );
        assert_eq!(error.status_code(), StatusCode::BAD_REQUEST);
    }
}
