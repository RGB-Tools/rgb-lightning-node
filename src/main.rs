#[cfg(not(any(feature = "bitcoind", feature = "electrum", feature = "esplora")))]
compile_error!(
    "at least one of the `bitcoind`, `electrum` and `esplora` features needs to be enabled"
);

// LDK can only sync against an electrum or esplora indexer
#[cfg(all(
    feature = "transaction-sync",
    not(any(feature = "electrum", feature = "esplora"))
))]
compile_error!("the `transaction-sync` feature requires `electrum` or `esplora`");

#[cfg(not(any(feature = "block-sync", feature = "transaction-sync")))]
compile_error!(
    "at least one of the `block-sync` and `transaction-sync` features needs to be enabled"
);

mod args;
mod auth;
mod backup;
mod crypto;
mod disk;
mod error;
mod ldk;
mod ldk_chain_backend;
mod rgb;
mod rgb_file_transfer;
mod routes;
mod swap;
mod utils;

// the test suite calls into `electrum_client` to wait for electrs to catch up with bitcoind, and
// that crate is only pulled in by the `electrum` feature
#[cfg(all(test, feature = "electrum"))]
mod test;

use anyhow::Result;
use axum::{
    extract::DefaultBodyLimit,
    http::Request,
    middleware,
    response::Response,
    routing::{get, post},
    Router,
};
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::signal;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing::Span;
use tracing_subscriber::{
    filter,
    fmt::{
        format::{DefaultFields, Writer},
        FormatFields,
    },
    prelude::*,
};

use crate::args::UserArgs;
use crate::auth::conditional_auth_middleware;
use crate::error::AppError;
use crate::ldk::stop_ldk;
use crate::rgb_file_transfer::MAX_CONSIGNMENT_SIZE;
use crate::routes::{
    address, asset_balance, asset_metadata, backup, btc_balance, change_password,
    check_indexer_url, check_proxy_endpoint, close_channel, connect_peer, create_utxos,
    decode_ln_invoice, decode_rgb_invoice, decode_swapstring, disconnect_peer, estimate_fee,
    fail_transfers, get_asset_media, get_channel_id, get_consignment, get_payment, get_swap,
    inflate, init, invoice_status, issue_asset_cfa, issue_asset_ifa, issue_asset_nia,
    issue_asset_uda, keysend, link, list_assets, list_channels, list_payments, list_peers,
    list_swaps, list_transactions, list_transfers, list_unspents, ln_invoice, lock, maker_execute,
    maker_init, network_info, node_info, open_channel, post_asset_media, provide_out_of_band_ack,
    provide_out_of_band_consignment, refresh_transfers, restore, revoke_token, rgb_invoice,
    send_btc, send_onion_message, send_payment, send_rgb, shutdown, sign_message, sync, taker,
    unlock,
};
use crate::utils::{start_daemon, AppState, LOGS_DIR};

pub(crate) static FATAL_ERROR: OnceLock<String> = OnceLock::new();

// how long a fatal shutdown waits for an in-progress state change (unlock or lock)
const STATE_CHANGE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(60);

#[tokio::main]
async fn main() -> Result<()> {
    let args = args::parse_startup_args()?;

    // stdout logger
    let stdout_log = tracing_subscriber::fmt::layer().fmt_fields(TypedFields::default());

    // file logger
    let log_dir = args.storage_dir_path.join(LOGS_DIR);
    let file_appender = tracing_appender::rolling::daily(&log_dir, "rln.log");
    let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);
    let file_log = tracing_subscriber::fmt::layer()
        .with_file(true)
        .with_line_number(true)
        .with_target(true)
        .with_thread_ids(true)
        .with_thread_names(true)
        .with_writer(non_blocking);

    tracing_subscriber::registry()
        .with(stdout_log.with_filter(filter::LevelFilter::INFO))
        .with(file_log.with_filter(filter::LevelFilter::DEBUG))
        .init();

    let addr = SocketAddr::from(([0, 0, 0, 0], args.daemon_listening_port));

    let (router, app_state) = app(args).await?;

    let default_panic_hook = std::panic::take_hook();
    let cancel_token = app_state.cancel_token.clone();
    std::panic::set_hook(Box::new(move |panic_info| {
        tracing::error!("{panic_info}");
        let _ = FATAL_ERROR.set(panic_info.to_string());
        cancel_token.cancel();
        default_panic_hook(panic_info);
    }));

    tracing::info!("Listening on {}", addr);
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal(app_state))
        .await
        .unwrap();

    if let Some(fatal_error) = FATAL_ERROR.get() {
        tracing::error!("Shutting down due to fatal error: {fatal_error}");
        // `process::exit` runs no destructors, so the file logger has to be flushed by hand:
        // dropping the guard waits for the appender to write out what is still buffered
        drop(_guard);
        std::process::exit(70); // sysexits EX_SOFTWARE
    }

    Ok(())
}

pub(crate) async fn app(args: UserArgs) -> Result<(Router, Arc<AppState>), AppError> {
    let app_state = start_daemon(&args).await?;

    let router = Router::new()
        .route(
            "/postassetmedia",
            post(post_asset_media).layer(RequestBodyLimitLayer::new(
                args.max_media_upload_size_mb as usize * 1024 * 1024,
            )),
        )
        .route(
            "/provideoutofbandconsignment",
            post(provide_out_of_band_consignment).layer(RequestBodyLimitLayer::new(
                args.max_aggregated_media_size_per_channel_mb as usize * 1024 * 1024
                    + MAX_CONSIGNMENT_SIZE,
            )),
        )
        // all routes before this will have the default body limit disabled
        .layer(DefaultBodyLimit::disable())
        .route("/address", post(address))
        .route("/assetbalance", post(asset_balance))
        .route("/assetmetadata", post(asset_metadata))
        .route("/backup", post(backup))
        .route("/btcbalance", post(btc_balance))
        .route("/changepassword", post(change_password))
        .route("/checkindexerurl", post(check_indexer_url))
        .route("/checkproxyendpoint", post(check_proxy_endpoint))
        .route("/closechannel", post(close_channel))
        .route("/connectpeer", post(connect_peer))
        .route("/createutxos", post(create_utxos))
        .route("/decodelninvoice", post(decode_ln_invoice))
        .route("/decodergbinvoice", post(decode_rgb_invoice))
        .route("/decodeswapstring", post(decode_swapstring))
        .route("/disconnectpeer", post(disconnect_peer))
        .route("/estimatefee", post(estimate_fee))
        .route("/failtransfers", post(fail_transfers))
        .route("/getassetmedia", post(get_asset_media))
        .route("/getchannelid", post(get_channel_id))
        .route("/getconsignment", post(get_consignment))
        .route("/getpayment", post(get_payment))
        .route("/getswap", post(get_swap))
        .route("/inflate", post(inflate))
        .route("/init", post(init))
        .route("/invoicestatus", post(invoice_status))
        .route("/issueassetcfa", post(issue_asset_cfa))
        .route("/issueassetifa", post(issue_asset_ifa))
        .route("/issueassetnia", post(issue_asset_nia))
        .route("/issueassetuda", post(issue_asset_uda))
        .route("/keysend", post(keysend))
        .route("/link", post(link))
        .route("/listassets", post(list_assets))
        .route("/listchannels", get(list_channels))
        .route("/listpayments", get(list_payments))
        .route("/listpeers", get(list_peers))
        .route("/listswaps", get(list_swaps))
        .route("/listtransactions", post(list_transactions))
        .route("/listtransfers", post(list_transfers))
        .route("/listunspents", post(list_unspents))
        .route("/lninvoice", post(ln_invoice))
        .route("/lock", post(lock))
        .route("/makerexecute", post(maker_execute))
        .route("/makerinit", post(maker_init))
        .route("/networkinfo", get(network_info))
        .route("/nodeinfo", get(node_info))
        .route("/openchannel", post(open_channel))
        .route("/provideoutofbandack", post(provide_out_of_band_ack))
        .route("/refreshtransfers", post(refresh_transfers))
        .route("/restore", post(restore))
        .route("/revoketoken", post(revoke_token))
        .route("/rgbinvoice", post(rgb_invoice))
        .route("/sendbtc", post(send_btc))
        .route("/sendonionmessage", post(send_onion_message))
        .route("/sendpayment", post(send_payment))
        .route("/sendrgb", post(send_rgb))
        .route("/shutdown", post(shutdown))
        .route("/signmessage", post(sign_message))
        .route("/sync", post(sync))
        .route("/taker", post(taker))
        .route("/unlock", post(unlock))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|request: &Request<_>| {
                    tracing::info_span!(
                        "request",
                        status_code = tracing::field::Empty,
                        uri = tracing::field::display(request.uri()),
                        request_id = tracing::field::display(uuid::Uuid::new_v4()),
                    )
                })
                .on_request(|_request: &Request<_>, _span: &Span| {
                    tracing::info!("STARTED");
                })
                .on_response(|response: &Response, latency: Duration, span: &Span| {
                    span.record("status_code", tracing::field::display(response.status()));
                    tracing::info!("ENDED in {:?}", latency);
                }),
        )
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            conditional_auth_middleware,
        ))
        .layer(CorsLayer::permissive())
        .with_state(app_state.clone());

    Ok((router, app_state))
}

impl AppState {
    fn wait_state_change(&self) -> bool {
        let _unlocked_state = self.get_unlocked_app_state();
        let mut changing_state = self.get_changing_state();
        if !*changing_state {
            *changing_state = true;
            return true;
        }
        false
    }
}

/// Tokio signal handler that will wait for a user to press CTRL+C.
async fn shutdown_signal(app_state: Arc<AppState>) {
    let cancel_token = app_state.cancel_token.clone();

    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
        _ = cancel_token.cancelled() => {},
    }

    tracing::info!("Received a shutdown signal");

    let app_state_copy = app_state.clone();
    // only a fatal shutdown gives up on an in-progress state change: nobody is waiting for the
    // node and the exit code still has to be reported, so it cannot wait forever
    let deadline = FATAL_ERROR
        .get()
        .map(|_| Instant::now() + STATE_CHANGE_SHUTDOWN_TIMEOUT);
    loop {
        {
            if app_state_copy.wait_state_change() {
                break;
            }
        }
        if deadline.is_some_and(|deadline| Instant::now() > deadline) {
            tracing::warn!(
                "State change did not complete within {}s, shutting down anyway",
                STATE_CHANGE_SHUTDOWN_TIMEOUT.as_secs()
            );
            break;
        }
        tracing::info!("Will shutdown after change state is complete");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    stop_ldk(app_state.clone()).await;
}

// workaround for https://github.com/tokio-rs/tracing/issues/1372
#[derive(Default)]
struct TypedFields(DefaultFields);

impl<'writer> FormatFields<'writer> for TypedFields {
    fn format_fields<R: tracing_subscriber::field::RecordFields>(
        &self,
        writer: Writer<'writer>,
        fields: R,
    ) -> std::fmt::Result {
        self.0.format_fields(writer, fields)
    }
}
