use axum::{Router, Json, extract::{State, Query, Request}, response::Response};
use axum::routing::get;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use crate::AppState;
use crate::cache::IpEntry;
use crate::enrichment;

const MAX_TOP_LIMIT: u32 = 1000;

#[derive(Deserialize)]
pub struct LookupParams {
    ip: String,
}

#[derive(Deserialize)]
pub struct TopParams {
    limit: Option<u32>,
}

#[derive(Serialize)]
pub struct StatsResponse {
    total_ips: i64,
    enriched: i64,
    api_calls_today: HashMap<String, u32>,
}

#[derive(Serialize)]
pub struct HealthResponse {
    ok: bool,
    version: &'static str,
}

#[derive(Serialize)]
struct LookupResponse {
    ip: String,
    geo: GeoData,
    network: NetworkData,
    threat: ThreatData,
    services: ServicesData,
}

#[derive(Serialize)]
struct GeoData {
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    longitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timezone: Option<String>,
}

#[derive(Serialize)]
struct NetworkData {
    #[serde(skip_serializing_if = "Option::is_none")]
    asn_org: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ptr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anycast: Option<bool>,
}

#[derive(Serialize)]
struct ThreatData {
    #[serde(skip_serializing_if = "Option::is_none")]
    abuse_score: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    abuse_reports: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_tor: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_vpn: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_proxy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_datacenter: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_crawler: Option<bool>,
}

#[derive(Serialize)]
struct ServicesData {
    ports: Vec<u16>,
    vulns: Vec<String>,
    hostnames: Vec<String>,
    tags: Vec<String>,
}

#[derive(Serialize)]
struct ProviderResponse {
    ip: String,
    geoip: ProviderGeoip,
    abuseipdb: ProviderAbuseipdb,
    shodan: ProviderShodan,
    ptr: ProviderPtr,
    ipapi: ProviderIpapi,
    ipinfo: ProviderIpinfo,
}

#[derive(Serialize)]
struct ProviderGeoip {
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    longitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    asn_org: Option<String>,
}

#[derive(Serialize)]
struct ProviderAbuseipdb {
    #[serde(skip_serializing_if = "Option::is_none")]
    score: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reports: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_tor: Option<bool>,
}

#[derive(Serialize)]
struct ProviderShodan {
    ports: Vec<u16>,
    vulns: Vec<String>,
    hostnames: Vec<String>,
    tags: Vec<String>,
}

#[derive(Serialize)]
struct ProviderPtr {
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
}

#[derive(Serialize)]
struct ProviderIpapi {
    #[serde(skip_serializing_if = "Option::is_none")]
    is_vpn: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_proxy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_datacenter: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_crawler: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_tor: Option<bool>,
}

#[derive(Serialize)]
struct ProviderIpinfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    longitude: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    org: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timezone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anycast: Option<bool>,
}

struct GeoCandidate {
    provider: &'static str,
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
    region: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    timezone: Option<String>,
}

impl GeoCandidate {
    fn specificity(&self) -> u8 {
        let mut score = 0;
        if self.country.is_some() { score += 1; }
        if self.city.is_some() { score += 2; }
        if self.latitude.is_some() { score += 1; }
        score
    }
}

fn resolve_geo(e: &IpEntry, cfg: &crate::config::ServerConfig) -> GeoData {
    let geoip = GeoCandidate {
        provider: "geoip",
        country: e.country.clone(),
        country_code: e.geoip_country_code.clone(),
        city: e.city.clone(),
        region: None,
        latitude: e.latitude,
        longitude: e.longitude,
        timezone: e.geoip_timezone.clone(),
    };
    let ipinfo = GeoCandidate {
        provider: "ipinfo",
        country: e.ipinfo_country.clone(),
        country_code: e.ipinfo_country.clone(),
        city: e.ipinfo_city.clone(),
        region: e.ipinfo_region.clone(),
        latitude: e.ipinfo_latitude,
        longitude: e.ipinfo_longitude,
        timezone: e.ipinfo_timezone.clone(),
    };

    let candidates = [geoip, ipinfo];
    let is_priority = cfg.geo_strategy == "priority";

    let winner = if is_priority {
        cfg.geo_priority.iter()
            .find_map(|name| candidates.iter().find(|c| c.provider == name && c.specificity() > 0))
            .unwrap_or(&candidates[0])
    } else {
        let mut best = &candidates[0];
        for c in &candidates[1..] {
            if c.specificity() > best.specificity() {
                best = c;
            }
        }
        best
    };

    GeoData {
        country: winner.country.clone(),
        country_code: winner.country_code.clone().or_else(|| {
            if is_priority { None } else { e.abuse_country.clone() }
        }),
        city: winner.city.clone(),
        region: winner.region.clone().or_else(|| {
            if is_priority { None } else { e.ipinfo_region.clone() }
        }),
        latitude: winner.latitude,
        longitude: winner.longitude,
        timezone: winner.timezone.clone().or_else(|| {
            if is_priority { None } else { e.ipinfo_timezone.clone() }
        }),
    }
}

fn non_empty(s: &Option<String>) -> Option<String> {
    s.as_deref().filter(|s| !s.is_empty()).map(String::from)
}

fn csv_to_vec(s: &Option<String>) -> Vec<String> {
    s.as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| s.split(',').map(String::from).collect())
        .unwrap_or_default()
}

fn csv_to_ports(s: &Option<String>) -> Vec<u16> {
    s.as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| s.split(',').filter_map(|p| p.parse().ok()).collect())
        .unwrap_or_default()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0) as usize;
        let y = b.get(i).copied().unwrap_or(0) as usize;
        diff |= x ^ y;
    }
    diff == 0
}

fn to_lookup_response(e: &IpEntry, cfg: &crate::config::ServerConfig) -> LookupResponse {
    LookupResponse {
        ip: e.ip.clone(),
        geo: resolve_geo(e, cfg),
        network: NetworkData {
            asn_org: e.asn_org.clone().or_else(|| e.ipinfo_org.clone()),
            isp: e.isp.clone(),
            domain: e.domain.clone(),
            ptr: non_empty(&e.ptr).or_else(|| e.ipinfo_hostname.clone()),
            usage_type: e.usage_type.clone(),
            anycast: e.anycast,
        },
        threat: ThreatData {
            abuse_score: e.abuse_score,
            abuse_reports: e.abuse_reports,
            is_tor: e.is_tor,
            is_vpn: e.is_vpn,
            is_proxy: e.is_proxy,
            is_datacenter: e.is_datacenter,
            is_crawler: e.is_crawler,
        },
        services: ServicesData {
            ports: csv_to_ports(&e.shodan_ports),
            vulns: csv_to_vec(&e.shodan_vulns),
            hostnames: csv_to_vec(&e.shodan_hostnames),
            tags: csv_to_vec(&e.shodan_tags),
        },
    }
}

fn to_provider_response(e: &IpEntry) -> ProviderResponse {
    ProviderResponse {
        ip: e.ip.clone(),
        geoip: ProviderGeoip {
            country: e.country.clone(),
            city: e.city.clone(),
            latitude: e.latitude,
            longitude: e.longitude,
            asn_org: e.asn_org.clone(),
        },
        abuseipdb: ProviderAbuseipdb {
            score: e.abuse_score,
            reports: e.abuse_reports,
            country_code: e.abuse_country.clone(),
            usage_type: e.usage_type.clone(),
            isp: e.isp.clone(),
            domain: e.domain.clone(),
            is_tor: e.is_tor,
        },
        shodan: ProviderShodan {
            ports: csv_to_ports(&e.shodan_ports),
            vulns: csv_to_vec(&e.shodan_vulns),
            hostnames: csv_to_vec(&e.shodan_hostnames),
            tags: csv_to_vec(&e.shodan_tags),
        },
        ptr: ProviderPtr {
            hostname: non_empty(&e.ptr),
        },
        ipapi: ProviderIpapi {
            is_vpn: e.is_vpn,
            is_proxy: e.is_proxy,
            is_datacenter: e.is_datacenter,
            is_crawler: e.is_crawler,
            is_tor: if e.ipapi_ttl > 0 { e.is_tor } else { None },
        },
        ipinfo: ProviderIpinfo {
            hostname: e.ipinfo_hostname.clone(),
            country: e.ipinfo_country.clone(),
            city: e.ipinfo_city.clone(),
            region: e.ipinfo_region.clone(),
            latitude: e.ipinfo_latitude,
            longitude: e.ipinfo_longitude,
            org: e.ipinfo_org.clone(),
            timezone: e.ipinfo_timezone.clone(),
            anycast: e.anycast,
        },
    }
}

async fn require_auth(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if let Some(ref expected) = state.api_key {
        let provided = req.headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));

        match provided {
            Some(token) if constant_time_eq(token.as_bytes(), expected.as_bytes()) => {}
            _ => return Err(StatusCode::UNAUTHORIZED),
        }
    }
    Ok(next.run(req).await)
}

pub async fn run(state: Arc<AppState>) {
    let port = state.cfg.server.port;

    let authed = Router::new()
        .route("/api/lookup", get(lookup))
        .route("/api/lookup/raw", get(lookup_raw))
        .route("/api/top", get(top))
        .route("/api/stats", get(stats))
        .route("/metrics", get(metrics))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let app = Router::new()
        .merge(authed)
        .route("/healthz", get(health))
        .with_state(state);

    let addr = format!("0.0.0.0:{port}");
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(addr, error = %e, "failed to bind");
            std::process::exit(1);
        }
    };
    tracing::info!(port, "HTTP server listening");
    axum::serve(listener, app).await.unwrap();
}

async fn ensure_enriched(state: &Arc<AppState>, ip_str: &str) -> Option<IpEntry> {
    enrichment::enrich_ip(state, ip_str).await;
    let db = state.db.lock().await;
    db.get(ip_str)
}

async fn lookup(
    State(state): State<Arc<AppState>>,
    Query(params): Query<LookupParams>,
) -> Result<Json<LookupResponse>, StatusCode> {
    let ip: IpAddr = params.ip.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    let ip_str = ip.to_string();

    match ensure_enriched(&state, &ip_str).await {
        Some(entry) => Ok(Json(to_lookup_response(&entry, &state.cfg.server))),
        None => Err(StatusCode::NOT_FOUND),
    }
}

async fn lookup_raw(
    State(state): State<Arc<AppState>>,
    Query(params): Query<LookupParams>,
) -> Result<Json<ProviderResponse>, StatusCode> {
    let ip: IpAddr = params.ip.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    let ip_str = ip.to_string();

    match ensure_enriched(&state, &ip_str).await {
        Some(entry) => Ok(Json(to_provider_response(&entry))),
        None => Err(StatusCode::NOT_FOUND),
    }
}

async fn top(State(state): State<Arc<AppState>>, Query(params): Query<TopParams>) -> Json<Vec<LookupResponse>> {
    let limit = params.limit.unwrap_or(15).min(MAX_TOP_LIMIT);
    let db = state.db.lock().await;
    let cfg = &state.cfg.server;
    Json(db.top_abusive(limit).iter().map(|e| to_lookup_response(e, cfg)).collect())
}

async fn stats(State(state): State<Arc<AppState>>) -> Json<StatsResponse> {
    let db = state.db.lock().await;
    let (total, enriched) = db.ip_counts();
    let calls = db.all_api_calls_today();
    Json(StatsResponse {
        total_ips: total,
        enriched,
        api_calls_today: calls.into_iter().collect(),
    })
}

async fn health(State(state): State<Arc<AppState>>) -> (StatusCode, Json<HealthResponse>) {
    let db_ok = {
        let db = state.db.lock().await;
        db.is_healthy()
    };
    let status = if db_ok { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (status, Json(HealthResponse { ok: db_ok, version: env!("CARGO_PKG_VERSION") }))
}

async fn metrics(State(state): State<Arc<AppState>>) -> ([(axum::http::HeaderName, &'static str); 1], String) {
    let db = state.db.lock().await;
    let (total, enriched) = db.ip_counts();
    let api_calls = db.all_api_calls_today();
    let providers = &state.cfg.providers;

    let mut body = format!(
        "# HELP ip_enrichment_ips_total Total IPs in cache\n\
         # TYPE ip_enrichment_ips_total gauge\n\
         ip_enrichment_ips_total {total}\n\
         # HELP ip_enrichment_ips_enriched IPs with abuse score data\n\
         # TYPE ip_enrichment_ips_enriched gauge\n\
         ip_enrichment_ips_enriched {enriched}\n\
         # HELP ip_enrichment_provider_enabled Whether a provider is enabled\n\
         # TYPE ip_enrichment_provider_enabled gauge\n\
         ip_enrichment_provider_enabled{{provider=\"geoip\"}} {geoip}\n\
         ip_enrichment_provider_enabled{{provider=\"abuseipdb\"}} {abuseipdb}\n\
         ip_enrichment_provider_enabled{{provider=\"shodan\"}} {shodan}\n\
         ip_enrichment_provider_enabled{{provider=\"ptr\"}} {ptr}\n\
         ip_enrichment_provider_enabled{{provider=\"ipapi\"}} {ipapi}\n\
         ip_enrichment_provider_enabled{{provider=\"ipinfo\"}} {ipinfo}\n\
         ip_enrichment_provider_enabled{{provider=\"virustotal\"}} {vt}\n\
         ip_enrichment_provider_enabled{{provider=\"alienvault\"}} {otx}\n\
         # HELP ip_enrichment_api_daily_limit Configured daily API call limit per provider\n\
         # TYPE ip_enrichment_api_daily_limit gauge\n\
         ip_enrichment_api_daily_limit{{provider=\"abuseipdb\"}} {abuse_limit}\n\
         ip_enrichment_api_daily_limit{{provider=\"ipapi\"}} {ipapi_limit}\n\
         ip_enrichment_api_daily_limit{{provider=\"virustotal\"}} {vt_limit}\n",
        geoip = providers.geoip.enabled as u8,
        abuseipdb = providers.abuseipdb.enabled as u8,
        shodan = providers.shodan.enabled as u8,
        ptr = providers.ptr.enabled as u8,
        ipapi = providers.ipapi.enabled as u8,
        ipinfo = providers.ipinfo.enabled as u8,
        vt = providers.virustotal.enabled as u8,
        otx = providers.alienvault.enabled as u8,
        abuse_limit = providers.abuseipdb.daily_limit,
        ipapi_limit = providers.ipapi.daily_limit,
        vt_limit = providers.virustotal.daily_limit,
    );

    body.push_str("# HELP ip_enrichment_api_calls_today API calls made today per provider\n\
                    # TYPE ip_enrichment_api_calls_today gauge\n");
    for (provider, count) in &api_calls {
        body.push_str(&format!(
            "ip_enrichment_api_calls_today{{provider=\"{provider}\"}} {count}\n"
        ));
    }

    let max = state.cfg.server.max_concurrent_enrichments;
    let in_flight = max - state.enrichment_semaphore.available_permits();
    body.push_str(&format!(
        "# HELP ip_enrichment_tasks_in_flight Current enrichment tasks running\n\
         # TYPE ip_enrichment_tasks_in_flight gauge\n\
         ip_enrichment_tasks_in_flight {in_flight}\n\
         # HELP ip_enrichment_tasks_max Max concurrent enrichment tasks\n\
         # TYPE ip_enrichment_tasks_max gauge\n\
         ip_enrichment_tasks_max {max}\n"
    ));

    ([(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")], body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::Cache;
    use crate::config::Config;
    use axum::body::Body;
    use axum::http::{Request, StatusCode as SC};
    use tower::util::ServiceExt;

    fn test_state() -> Arc<AppState> {
        let cfg = Config::default();
        let max = cfg.server.max_concurrent_enrichments;
        Arc::new(AppState {
            db: tokio::sync::Mutex::new(Cache::open(":memory:")),
            cfg,
            geoip: tokio::sync::RwLock::new(None),
            client: reqwest::Client::new(),
            enrichment_semaphore: Arc::new(tokio::sync::Semaphore::new(max)),
            api_key: None,
            resolver: None,
            in_flight: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    fn test_state_with_auth(key: &str) -> Arc<AppState> {
        let state = test_state();
        Arc::new(AppState {
            api_key: Some(key.to_string()),
            db: tokio::sync::Mutex::new(Cache::open(":memory:")),
            cfg: Config::default(),
            geoip: tokio::sync::RwLock::new(None),
            client: reqwest::Client::new(),
            enrichment_semaphore: state.enrichment_semaphore.clone(),
            resolver: None,
            in_flight: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    fn app(state: Arc<AppState>) -> Router {
        let authed = Router::new()
            .route("/api/lookup", get(lookup))
            .route("/api/lookup/raw", get(lookup_raw))
            .route("/api/top", get(top))
            .route("/api/stats", get(stats))
            .route("/metrics", get(metrics))
            .layer(middleware::from_fn_with_state(state.clone(), require_auth));

        Router::new()
            .merge(authed)
            .route("/healthz", get(health))
            .with_state(state)
    }

    #[test]
    fn constant_time_eq_equal() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn constant_time_eq_different_content() {
        assert!(!constant_time_eq(b"secret", b"secreT"));
    }

    #[test]
    fn constant_time_eq_different_length() {
        assert!(!constant_time_eq(b"short", b"longer-key"));
        assert!(!constant_time_eq(b"a", b""));
    }

    #[test]
    fn csv_to_vec_basics() {
        assert_eq!(csv_to_vec(&Some("a,b,c".into())), vec!["a", "b", "c"]);
        assert_eq!(csv_to_vec(&Some("".into())), Vec::<String>::new());
        assert_eq!(csv_to_vec(&None), Vec::<String>::new());
    }

    #[test]
    fn csv_to_ports_basics() {
        assert_eq!(csv_to_ports(&Some("22,80,443".into())), vec![22, 80, 443]);
        assert_eq!(csv_to_ports(&Some("".into())), Vec::<u16>::new());
        assert_eq!(csv_to_ports(&Some("abc,80".into())), vec![80]); // skips invalid
    }

    #[test]
    fn non_empty_filters_empty_string() {
        assert_eq!(non_empty(&Some("hello".into())), Some("hello".into()));
        assert_eq!(non_empty(&Some("".into())), None);
        assert_eq!(non_empty(&None), None);
    }

    #[test]
    fn geo_candidate_specificity() {
        let full = GeoCandidate {
            provider: "test", country: Some("US".into()), country_code: None,
            city: Some("NYC".into()), region: None, latitude: Some(40.0),
            longitude: Some(-74.0), timezone: None,
        };
        assert_eq!(full.specificity(), 4); // country=1, city=2, lat=1

        let country_only = GeoCandidate {
            provider: "test", country: Some("US".into()), country_code: None,
            city: None, region: None, latitude: Some(37.0),
            longitude: Some(-97.0), timezone: None,
        };
        assert_eq!(country_only.specificity(), 2); // country=1, lat=1

        let empty = GeoCandidate {
            provider: "test", country: None, country_code: None,
            city: None, region: None, latitude: None,
            longitude: None, timezone: None,
        };
        assert_eq!(empty.specificity(), 0);
    }

    #[test]
    fn resolve_geo_best_picks_most_specific() {
        let mut entry = crate::cache::IpEntry::new("1.2.3.4");
        entry.country = Some("United States".into()); // GeoIP: country only
        entry.latitude = Some(37.0);
        entry.longitude = Some(-97.0);
        entry.ipinfo_country = Some("US".into()); // ipinfo: country + city
        entry.ipinfo_city = Some("Mountain View".into());
        entry.ipinfo_latitude = Some(37.4);
        entry.ipinfo_longitude = Some(-122.0);

        let cfg = crate::config::ServerConfig::default(); // geo_strategy = "best"
        let geo = resolve_geo(&entry, &cfg);
        assert_eq!(geo.city.as_deref(), Some("Mountain View")); // ipinfo wins
    }

    #[test]
    fn resolve_geo_best_prefers_first_on_tie() {
        let mut entry = crate::cache::IpEntry::new("1.2.3.4");
        entry.country = Some("The Netherlands".into());
        entry.city = Some("Amsterdam".into());
        entry.latitude = Some(52.37);
        entry.longitude = Some(4.89);
        entry.ipinfo_country = Some("NL".into());
        entry.ipinfo_city = Some("Amsterdam".into());
        entry.ipinfo_latitude = Some(52.38);
        entry.ipinfo_longitude = Some(4.90);

        let cfg = crate::config::ServerConfig::default();
        let geo = resolve_geo(&entry, &cfg);
        assert_eq!(geo.country.as_deref(), Some("The Netherlands")); // GeoIP wins tie
    }

    #[test]
    fn resolve_geo_priority_mode() {
        let mut entry = crate::cache::IpEntry::new("1.2.3.4");
        entry.country = Some("United States".into());
        entry.latitude = Some(37.0);
        entry.ipinfo_country = Some("US".into());
        entry.ipinfo_city = Some("Mountain View".into());
        entry.ipinfo_latitude = Some(37.4);
        entry.ipinfo_timezone = Some("America/Los_Angeles".into());

        let mut cfg = crate::config::ServerConfig::default();
        cfg.geo_strategy = "priority".into();
        cfg.geo_priority = vec!["geoip".into(), "ipinfo".into()];

        let geo = resolve_geo(&entry, &cfg);
        assert_eq!(geo.country.as_deref(), Some("United States")); // GeoIP wins by priority
        assert!(geo.timezone.is_none()); // priority mode: no cross-provider fallback
    }

    #[tokio::test]
    async fn healthz_returns_ok() {
        let state = test_state();
        let resp = app(state)
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await.unwrap();
        assert_eq!(resp.status(), SC::OK);
    }

    #[tokio::test]
    async fn lookup_invalid_ip_returns_400() {
        let state = test_state();
        let resp = app(state)
            .oneshot(Request::get("/api/lookup?ip=not-an-ip").body(Body::empty()).unwrap())
            .await.unwrap();
        assert_eq!(resp.status(), SC::BAD_REQUEST);
    }

    #[tokio::test]
    async fn auth_required_when_configured() {
        let state = test_state_with_auth("test-secret");
        let a = app(state);

        let no_auth = a.clone()
            .oneshot(Request::get("/api/stats").body(Body::empty()).unwrap())
            .await.unwrap();
        assert_eq!(no_auth.status(), SC::UNAUTHORIZED);

        let wrong_auth = a.clone()
            .oneshot(
                Request::get("/api/stats")
                    .header("authorization", "Bearer wrong")
                    .body(Body::empty()).unwrap()
            ).await.unwrap();
        assert_eq!(wrong_auth.status(), SC::UNAUTHORIZED);

        let good_auth = a
            .oneshot(
                Request::get("/api/stats")
                    .header("authorization", "Bearer test-secret")
                    .body(Body::empty()).unwrap()
            ).await.unwrap();
        assert_eq!(good_auth.status(), SC::OK);
    }

    #[tokio::test]
    async fn auth_not_required_when_unconfigured() {
        let state = test_state(); // no api_key
        let resp = app(state)
            .oneshot(Request::get("/api/stats").body(Body::empty()).unwrap())
            .await.unwrap();
        assert_eq!(resp.status(), SC::OK);
    }

    #[tokio::test]
    async fn healthz_bypasses_auth() {
        let state = test_state_with_auth("secret");
        let resp = app(state)
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await.unwrap();
        assert_eq!(resp.status(), SC::OK);
    }

    #[tokio::test]
    async fn top_respects_max_limit() {
        let state = test_state();
        let resp = app(state)
            .oneshot(
                Request::get("/api/top?limit=999999")
                    .body(Body::empty()).unwrap()
            ).await.unwrap();
        assert_eq!(resp.status(), SC::OK);
    }
}
