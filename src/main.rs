mod cache;
mod config;
mod enrichment;
mod server;
mod tailer;

use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tracing_subscriber::EnvFilter;

pub struct AppState {
    pub db: Mutex<cache::Cache>,
    pub cfg: config::Config,
    pub geoip: RwLock<Option<enrichment::geoip::GeoIP>>,
    pub client: reqwest::Client,
    pub enrichment_semaphore: Arc<Semaphore>,
    pub api_key: Option<String>,
    pub resolver: Option<hickory_resolver::TokioResolver>,
    pub in_flight: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("ip_enrichment=info".parse().unwrap()))
        .init();

    let config_path = std::env::var("CONFIG_PATH").unwrap_or_else(|_| "/etc/ip-enrichment/config.toml".into());
    let cfg = config::Config::load(&config_path);

    tracing::info!(port = cfg.server.port, log_path = %cfg.server.log_path, "starting ip-enrichment");
    tracing::info!(
        geoip = cfg.providers.geoip.enabled,
        abuseipdb = cfg.providers.abuseipdb.enabled,
        shodan = cfg.providers.shodan.enabled,
        ptr = cfg.providers.ptr.enabled,
        ipapi = cfg.providers.ipapi.enabled,
        ipinfo = cfg.providers.ipinfo.enabled,
        virustotal = cfg.providers.virustotal.enabled,
        alienvault = cfg.providers.alienvault.enabled,
        "provider status"
    );

    let api_key = cfg.resolve_api_key(&cfg.server.auth_key_env);
    if api_key.is_some() {
        tracing::info!("API authentication enabled");
    } else {
        tracing::info!("API authentication disabled (set {} to enable)", cfg.server.auth_key_env);
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("failed to build HTTP client");

    let resolver = hickory_resolver::TokioResolver::builder_tokio()
        .ok()
        .and_then(|b| b.build().ok());
    if resolver.is_none() {
        tracing::warn!("DNS resolver failed to initialize, PTR lookups will be skipped");
    }

    let geoip = if cfg.providers.geoip.enabled {
        enrichment::geoip::GeoIP::load(&cfg.providers.geoip.data_dir)
    } else { None };

    if geoip.is_some() {
        tracing::info!("GeoIP databases loaded");
    }

    let max_concurrent = cfg.server.max_concurrent_enrichments;

    let state = Arc::new(AppState {
        db: Mutex::new(cache::Cache::open(&cfg.server.db_path)),
        cfg,
        geoip: RwLock::new(geoip),
        client,
        enrichment_semaphore: Arc::new(Semaphore::new(max_concurrent)),
        api_key,
        resolver,
        in_flight: std::sync::Mutex::new(HashMap::new()),
    });

    let tailer_state = Arc::clone(&state);
    tokio::spawn(async move {
        tailer::tail_access_log(tailer_state).await;
    });

    if state.cfg.providers.geoip.enabled && state.cfg.providers.geoip.auto_update {
        let updater_state = Arc::clone(&state);
        tokio::spawn(async move {
            enrichment::geoip::auto_update_loop(updater_state).await;
        });
    }

    server::run(state).await;
}
