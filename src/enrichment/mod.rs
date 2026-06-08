pub mod geoip;
pub mod abuseipdb;
pub mod shodan;
pub mod ptr;
pub mod ipapi;
pub mod ipinfo;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use crate::{AppState, cache::IpEntry, config::parse_duration};

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn is_non_global(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => !is_global_v4(v4),
        Ok(IpAddr::V6(v6)) => !is_global_v6(v6),
        Err(_) => true,
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    if ip.is_loopback() { return false; }
    if ip.is_link_local() { return false; }
    if ip.is_broadcast() { return false; }
    if ip.is_unspecified() { return false; }
    if a == 10 { return false; }
    if a == 172 && (16..=31).contains(&b) { return false; }
    if a == 192 && b == 168 { return false; }
    if a == 100 && (64..=127).contains(&b) { return false; }
    if a == 192 && b == 0 && ip.octets()[2] == 0 { return false; }
    if a == 198 && (18..=19).contains(&b) { return false; }
    if a >= 240 { return false; }
    true
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() { return false; }
    if ip.is_unspecified() { return false; }
    let seg0 = ip.segments()[0];
    if seg0 & 0xffc0 == 0xfe80 { return false; }
    if seg0 & 0xfe00 == 0xfc00 { return false; }
    true
}

fn cleanup_in_flight(state: &Arc<AppState>, ip: &str) {
    let mut map = state.in_flight.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(lock) = map.get(ip)
        && Arc::strong_count(lock) <= 1
    {
        map.remove(ip);
    }
}

pub async fn enrich_ip(state: &Arc<AppState>, ip: &str) {
    if is_non_global(ip) { return; }

    let ip_lock = {
        let mut map = state.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(ip.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _guard = ip_lock.lock().await;

    let mut entry = {
        let db = state.db.lock().await;
        db.get(ip).unwrap_or_else(|| IpEntry::new(ip))
    };

    if entry.cached_at > 0 {
        let age = now() - entry.cached_at;
        if age < 60 {
            drop(_guard);
            drop(ip_lock);
            cleanup_in_flight(state, ip);
            return;
        }
    }

    let ts = now();
    let providers = &state.cfg.providers;

    if providers.geoip.enabled
        && let Some(ref geoip) = *state.geoip.read().await
        && let Ok(addr) = ip.parse::<IpAddr>()
    {
        let geo = geoip.lookup_city(&addr);
        entry.country = geo.country;
        entry.city = geo.city;
        entry.latitude = geo.latitude;
        entry.longitude = geo.longitude;
        entry.geoip_country_code = geo.country_code;
        entry.geoip_timezone = geo.timezone;
        entry.asn_org = geoip.lookup_asn(&addr);
    }

    if providers.abuseipdb.enabled {
        let expired = entry.abuse_ttl == 0 || ts > entry.abuse_ttl;
        if expired
            && let Some(key) = state.cfg.resolve_api_key(&providers.abuseipdb.api_key_env)
        {
            let calls = { state.db.lock().await.api_calls_today("abuseipdb") };
            if calls < providers.abuseipdb.daily_limit
                && let Some(abuse) = abuseipdb::lookup(&state.client, &key, ip).await
            {
                let score = abuse.score;
                let ttl = if score >= 75 {
                    parse_duration(&providers.abuseipdb.ttl_high)
                } else if score >= 25 {
                    parse_duration(&providers.abuseipdb.ttl_medium)
                } else {
                    parse_duration(&providers.abuseipdb.ttl_low)
                };
                entry.abuse_score = Some(abuse.score);
                entry.abuse_reports = Some(abuse.reports);
                entry.abuse_country = Some(abuse.country_code);
                entry.usage_type = Some(abuse.usage_type);
                entry.domain = Some(abuse.domain);
                entry.is_tor = Some(abuse.is_tor);
                entry.isp = Some(abuse.isp);
                entry.abuse_ttl = ts + ttl;
                state.db.lock().await.increment_api_calls("abuseipdb");
            }
        }
    }

    if providers.shodan.enabled {
        let ttl = parse_duration(&providers.shodan.ttl);
        let expired = entry.shodan_ttl == 0 || ts > entry.shodan_ttl;
        if expired
            && let Some(s) = shodan::lookup(&state.client, ip).await
        {
            entry.shodan_ports = Some(s.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","));
            entry.shodan_vulns = Some(s.vulns.join(","));
            entry.shodan_hostnames = Some(s.hostnames.join(","));
            entry.shodan_tags = Some(s.tags.join(","));
            entry.shodan_ttl = ts + ttl;
        }
    }

    if providers.ptr.enabled {
        let ttl = parse_duration(&providers.ptr.ttl);
        let needs_lookup = entry.ptr.is_none() || (entry.ptr_ttl > 0 && ts > entry.ptr_ttl);
        if needs_lookup
            && let Some(ref resolver) = state.resolver
        {
            entry.ptr = Some(ptr::lookup(resolver, ip).await.unwrap_or_default());
            entry.ptr_ttl = ts + ttl;
        }
    }

    if providers.ipapi.enabled {
        let ttl = parse_duration(&providers.ipapi.ttl);
        let expired = entry.ipapi_ttl == 0 || ts > entry.ipapi_ttl;
        if expired {
            let calls = { state.db.lock().await.api_calls_today("ipapi") };
            if calls < providers.ipapi.daily_limit
                && let Some(r) = ipapi::lookup(&state.client, ip).await
            {
                entry.is_vpn = Some(r.is_vpn);
                entry.is_proxy = Some(r.is_proxy);
                entry.is_datacenter = Some(r.is_datacenter);
                entry.is_crawler = Some(r.is_crawler);
                if r.is_tor { entry.is_tor = Some(true); }
                entry.ipapi_ttl = ts + ttl;
                state.db.lock().await.increment_api_calls("ipapi");
            }
        }
    }

    if providers.ipinfo.enabled {
        let ttl = parse_duration(&providers.ipinfo.ttl);
        let expired = entry.ipinfo_ttl == 0 || ts > entry.ipinfo_ttl;
        if expired
            && let Some(key) = state.cfg.resolve_api_key(&providers.ipinfo.api_key_env)
            && let Some(r) = ipinfo::lookup(&state.client, &key, ip).await
        {
                entry.ipinfo_hostname = r.hostname;
                entry.ipinfo_country = r.country;
                entry.ipinfo_city = r.city;
                entry.ipinfo_region = r.region;
                entry.ipinfo_timezone = r.timezone;
                entry.ipinfo_org = r.org;
                entry.anycast = Some(r.anycast);
                if let Some(ref loc) = r.loc {
                    let mut parts = loc.splitn(2, ',');
                    entry.ipinfo_latitude = parts.next().and_then(|s| s.parse().ok());
                    entry.ipinfo_longitude = parts.next().and_then(|s| s.parse().ok());
                }
                entry.ipinfo_ttl = ts + ttl;
                state.db.lock().await.increment_api_calls("ipinfo");
        }
    }

    entry.cached_at = ts;

    let db = state.db.lock().await;
    db.upsert(&entry);
    tracing::info!(
        ip,
        score = entry.abuse_score,
        country = entry.country.as_deref().unwrap_or("?"),
        org = entry.asn_org.as_deref().unwrap_or("?"),
        "enriched"
    );
    drop(db);

    drop(_guard);
    drop(ip_lock);
    cleanup_in_flight(state, ip);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ipv4_ranges() {
        assert!(is_non_global("10.0.0.1"));
        assert!(is_non_global("10.255.255.255"));
        assert!(is_non_global("172.16.0.1"));
        assert!(is_non_global("172.31.255.255"));
        assert!(is_non_global("192.168.0.1"));
        assert!(is_non_global("192.168.255.255"));
        assert!(is_non_global("127.0.0.1"));
        assert!(is_non_global("127.255.255.255"));
    }

    #[test]
    fn special_ipv4_ranges() {
        assert!(is_non_global("169.254.1.1"));       // link-local
        assert!(is_non_global("100.64.0.1"));         // CGNAT
        assert!(is_non_global("100.127.255.255"));    // CGNAT upper
        assert!(is_non_global("198.18.0.1"));         // benchmarking
        assert!(is_non_global("198.19.255.255"));     // benchmarking upper
        assert!(is_non_global("240.0.0.1"));          // reserved
        assert!(is_non_global("255.255.255.255"));    // broadcast
        assert!(is_non_global("0.0.0.0"));            // unspecified
        assert!(is_non_global("192.0.0.1"));          // IETF protocol
    }

    #[test]
    fn public_ipv4() {
        assert!(!is_non_global("8.8.8.8"));
        assert!(!is_non_global("1.1.1.1"));
        assert!(!is_non_global("45.148.10.174"));
        assert!(!is_non_global("172.15.255.255"));    // just below 172.16/12
        assert!(!is_non_global("172.32.0.0"));        // just above 172.31
        assert!(!is_non_global("100.63.255.255"));    // just below CGNAT
        assert!(!is_non_global("100.128.0.0"));       // just above CGNAT
    }

    #[test]
    fn private_ipv6() {
        assert!(is_non_global("::1"));                // loopback
        assert!(is_non_global("::"));                 // unspecified
        assert!(is_non_global("fe80::1"));            // link-local
        assert!(is_non_global("febf::1"));            // link-local upper
        assert!(is_non_global("fd00::1"));            // ULA
        assert!(is_non_global("fc00::1"));            // ULA
    }

    #[test]
    fn public_ipv6() {
        assert!(!is_non_global("2001:4860:4860::8888"));
        assert!(!is_non_global("2606:4700:4700::1111"));
    }

    #[test]
    fn invalid_ip_treated_as_non_global() {
        assert!(is_non_global("not-an-ip"));
        assert!(is_non_global("999.999.999.999"));
        assert!(is_non_global(""));
        assert!(is_non_global("..."));
    }
}
