//! An HTTP client which uses the Hyper legacy client to fetch a URL over the tailnet and prints the
//! response.
//!
//! Requires `tailscale-rs` to be compiled with the `hyper` feature.

use std::{error::Error, path::PathBuf};

use clap::Parser;
use http_body_util::BodyExt;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use tailscale::{Config, Device, hyper::TsHttpConnector};
use tracing::level_filters::LevelFilter;

#[derive(clap::Parser)]
#[command(version, about)]
struct Args {
    /// Path to a key file to use. Will be created if it doesn't exist.
    #[arg(short = 'c', long, default_value = "tsrs_keys.json")]
    key_file: PathBuf,

    /// The auth key to connect with.
    ///
    /// Can be omitted if the key file is already authenticated.
    #[arg(short = 'k', long, env = "TS_AUTH_KEY")]
    auth_key: Option<String>,

    /// The hostname this node will request.
    #[arg(short = 'H', long, default_value = "hyper-example")]
    hostname: Option<String>,

    /// The URL of the control URL to connect to.
    ///
    /// Uses the Tailscale control server by default if unspecified.
    #[arg(long, env = "TS_CONTROL_URL")]
    control_url: Option<url::Url>,

    /// The URL to fetch, e.g., `http://my-peer:8080/`.
    url: http::Uri,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_default_directive(LevelFilter::INFO.into())
                .from_env_lossy(),
        )
        .init();

    let args = Args::parse();

    let mut config = Config::default_with_key_file(&args.key_file).await?;
    config.requested_hostname = args.hostname;

    if let Some(url) = args.control_url {
        config.control_server_url = url;
    }

    let dev = Device::new(&config, args.auth_key).await?;
    if let tailscale::AuthState::NotAuthorized(url) = dev.is_authorized().await? {
        tracing::warn!("device isn't authorized, please visit {url} in your browser");
    }

    let client: Client<_, String> =
        Client::builder(TokioExecutor::new()).build(TsHttpConnector::from(dev));

    let response = client.get(args.url).await?;
    tracing::info!(status = %response.status(), "received response");

    let body = response.into_body().collect().await?.to_bytes();
    println!("{}", String::from_utf8_lossy(&body));

    Ok(())
}
