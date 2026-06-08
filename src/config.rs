use serde::Deserialize;
use std::fs;

#[derive(Debug, Default, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub providers: Providers,
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_log_path")]
    pub log_path: String,
    #[serde(default = "default_db_path")]
    pub db_path: String,
    #[serde(default = "default_status_codes")]
    pub status_codes: Vec<u16>,
    #[serde(default = "default_auth_env")]
    pub auth_key_env: String,
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_enrichments: usize,
    #[serde(default = "default_geo_strategy")]
    pub geo_strategy: String,
    #[serde(default = "default_geo_priority")]
    pub geo_priority: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            port: default_port(),
            log_path: default_log_path(),
            db_path: default_db_path(),
            status_codes: default_status_codes(),
            auth_key_env: default_auth_env(),
            max_concurrent_enrichments: default_max_concurrent(),
            geo_strategy: default_geo_strategy(),
            geo_priority: default_geo_priority(),
        }
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct Providers {
    #[serde(default)]
    pub geoip: GeoipConfig,
    #[serde(default)]
    pub abuseipdb: AbuseipdbConfig,
    #[serde(default)]
    pub shodan: ShodanConfig,
    #[serde(default)]
    pub ptr: PtrConfig,
    #[serde(default)]
    pub ipapi: IpapiConfig,
    #[serde(default)]
    pub ipinfo: IpinfoConfig,
    #[serde(default)]
    pub virustotal: VirustotalConfig,
    #[serde(default)]
    pub alienvault: AlienvaultConfig,
}

#[derive(Debug, Deserialize)]
pub struct GeoipConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub auto_update: bool,
    #[serde(default = "default_geoip_dir")]
    pub data_dir: String,
    #[serde(default = "default_7d")]
    pub update_interval: String,
}

impl Default for GeoipConfig {
    fn default() -> Self {
        Self { enabled: true, auto_update: true, data_dir: default_geoip_dir(), update_interval: default_7d() }
    }
}

#[derive(Debug, Deserialize)]
pub struct AbuseipdbConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_abuseipdb_env")]
    pub api_key_env: String,
    #[serde(default = "default_daily_limit")]
    pub daily_limit: u32,
    #[serde(default = "default_30d")]
    pub ttl_high: String,
    #[serde(default = "default_7d")]
    pub ttl_medium: String,
    #[serde(default = "default_3d")]
    pub ttl_low: String,
}

impl Default for AbuseipdbConfig {
    fn default() -> Self {
        Self {
            enabled: true, api_key_env: default_abuseipdb_env(),
            daily_limit: default_daily_limit(),
            ttl_high: default_30d(), ttl_medium: default_7d(), ttl_low: default_3d(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ShodanConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_7d")]
    pub ttl: String,
}

impl Default for ShodanConfig {
    fn default() -> Self { Self { enabled: true, ttl: default_7d() } }
}

#[derive(Debug, Deserialize)]
pub struct PtrConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_30d")]
    pub ttl: String,
}

impl Default for PtrConfig {
    fn default() -> Self { Self { enabled: true, ttl: default_30d() } }
}

#[derive(Debug, Deserialize)]
pub struct IpapiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ipapi_limit")]
    pub daily_limit: u32,
    #[serde(default = "default_7d")]
    pub ttl: String,
}

impl Default for IpapiConfig {
    fn default() -> Self { Self { enabled: false, daily_limit: default_ipapi_limit(), ttl: default_7d() } }
}

#[derive(Debug, Deserialize)]
pub struct IpinfoConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ipinfo_env")]
    pub api_key_env: String,
    #[serde(default = "default_7d")]
    pub ttl: String,
}

impl Default for IpinfoConfig {
    fn default() -> Self { Self { enabled: false, api_key_env: default_ipinfo_env(), ttl: default_7d() } }
}

#[derive(Debug, Deserialize)]
pub struct VirustotalConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_vt_env")]
    pub api_key_env: String,
    #[serde(default = "default_vt_limit")]
    pub daily_limit: u32,
    #[serde(default = "default_7d")]
    pub ttl: String,
}

impl Default for VirustotalConfig {
    fn default() -> Self {
        Self { enabled: false, api_key_env: default_vt_env(), daily_limit: default_vt_limit(), ttl: default_7d() }
    }
}

#[derive(Debug, Deserialize)]
pub struct AlienvaultConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_otx_env")]
    pub api_key_env: String,
    #[serde(default = "default_7d")]
    pub ttl: String,
}

impl Default for AlienvaultConfig {
    fn default() -> Self { Self { enabled: false, api_key_env: default_otx_env(), ttl: default_7d() } }
}

fn default_status_codes() -> Vec<u16> { vec![403] }
fn default_port() -> u16 { 8090 }
fn default_log_path() -> String { "/var/log/nginx/access.log".into() }
fn default_db_path() -> String { "/data/enrichment.db".into() }
fn default_geoip_dir() -> String { "/data/geoip".into() }
fn default_auth_env() -> String { "IP_ENRICHMENT_API_KEY".into() }
fn default_max_concurrent() -> usize { 20 }
fn default_true() -> bool { true }
fn default_daily_limit() -> u32 { 900 }
fn default_vt_limit() -> u32 { 450 }
fn default_3d() -> String { "3d".into() }
fn default_7d() -> String { "7d".into() }
fn default_30d() -> String { "30d".into() }
fn default_abuseipdb_env() -> String { "ABUSEIPDB_API_KEY".into() }
fn default_geo_strategy() -> String { "best".into() }
fn default_geo_priority() -> Vec<String> { vec!["geoip".into(), "ipinfo".into()] }
fn default_ipapi_limit() -> u32 { 950 }
fn default_ipinfo_env() -> String { "IPINFO_API_KEY".into() }
fn default_vt_env() -> String { "VIRUSTOTAL_API_KEY".into() }
fn default_otx_env() -> String { "OTX_API_KEY".into() }

pub fn parse_duration(s: &str) -> i64 {
    let s = s.trim();
    let val = if let Some(d) = s.strip_suffix('d') {
        d.parse::<i64>().unwrap_or(7) * 86400
    } else if let Some(h) = s.strip_suffix('h') {
        h.parse::<i64>().unwrap_or(24) * 3600
    } else {
        s.parse::<i64>().unwrap_or(7 * 86400)
    };
    val.max(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_days() {
        assert_eq!(parse_duration("7d"), 7 * 86400);
        assert_eq!(parse_duration("30d"), 30 * 86400);
        assert_eq!(parse_duration("1d"), 86400);
    }

    #[test]
    fn parse_duration_hours() {
        assert_eq!(parse_duration("24h"), 24 * 3600);
        assert_eq!(parse_duration("1h"), 3600);
    }

    #[test]
    fn parse_duration_negative_clamped() {
        assert_eq!(parse_duration("-1d"), 0);
        assert_eq!(parse_duration("-5h"), 0);
    }

    #[test]
    fn parse_duration_raw_seconds() {
        assert_eq!(parse_duration("3600"), 3600);
    }

    #[test]
    fn parse_duration_invalid_defaults_to_7d() {
        assert_eq!(parse_duration("abc"), 7 * 86400);
        assert_eq!(parse_duration(""), 7 * 86400);
    }

    #[test]
    fn parse_duration_trims_whitespace() {
        assert_eq!(parse_duration("  7d  "), 7 * 86400);
    }

    #[test]
    fn config_defaults_sensible() {
        let cfg = Config::default();
        assert_eq!(cfg.server.port, 8090);
        assert_eq!(cfg.server.status_codes, vec![403]);
        assert_eq!(cfg.server.max_concurrent_enrichments, 20);
        assert_eq!(cfg.server.geo_strategy, "best");
        assert!(cfg.providers.geoip.enabled);
        assert!(cfg.providers.abuseipdb.enabled);
        assert!(!cfg.providers.ipapi.enabled);
        assert!(!cfg.providers.ipinfo.enabled);
    }

    #[test]
    fn config_loads_missing_file_returns_defaults() {
        let cfg = Config::load("/nonexistent/path.toml");
        assert_eq!(cfg.server.port, 8090);
    }

    #[test]
    fn resolve_api_key_missing_returns_none() {
        let cfg = Config::default();
        assert_eq!(cfg.resolve_api_key("DEFINITELY_NOT_SET_9999"), None);
    }
}

impl Config {
    pub fn load(path: &str) -> Self {
        match fs::read_to_string(path) {
            Ok(contents) => {
                toml::from_str(&contents).unwrap_or_else(|e| {
                    tracing::error!(error = %e, "failed to parse config, using defaults");
                    Config::default()
                })
            }
            Err(_) => {
                tracing::info!(path, "no config file found, using defaults");
                Config::default()
            }
        }
    }

    pub fn resolve_api_key(&self, env_name: &str) -> Option<String> {
        std::env::var(env_name).ok().filter(|s| !s.is_empty())
    }
}

