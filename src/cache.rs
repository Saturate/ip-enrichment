use rusqlite::Connection;
use serde::Serialize;

pub struct Cache {
    conn: Connection,
}

#[derive(Debug, Serialize, Clone)]
pub struct IpEntry {
    pub ip: String,
    // GeoIP
    pub country: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub asn_org: Option<String>,
    // AbuseIPDB
    pub isp: Option<String>,
    pub abuse_score: Option<i32>,
    pub abuse_reports: Option<i32>,
    pub abuse_country: Option<String>,
    pub usage_type: Option<String>,
    pub domain: Option<String>,
    pub is_tor: Option<bool>,
    // Shodan
    pub shodan_ports: Option<String>,
    pub shodan_vulns: Option<String>,
    pub shodan_hostnames: Option<String>,
    pub shodan_tags: Option<String>,
    // PTR
    pub ptr: Option<String>,
    // ipapi.is
    pub is_vpn: Option<bool>,
    pub is_proxy: Option<bool>,
    pub is_datacenter: Option<bool>,
    pub is_crawler: Option<bool>,
    // ipinfo.io
    pub ipinfo_city: Option<String>,
    pub ipinfo_region: Option<String>,
    pub ipinfo_country: Option<String>,
    pub ipinfo_latitude: Option<f64>,
    pub ipinfo_longitude: Option<f64>,
    pub ipinfo_org: Option<String>,
    pub ipinfo_timezone: Option<String>,
    pub ipinfo_hostname: Option<String>,
    pub anycast: Option<bool>,
    // GeoIP extras
    pub geoip_country_code: Option<String>,
    pub geoip_timezone: Option<String>,
    // Cache metadata (TTL fields store absolute expiration timestamps)
    pub cached_at: i64,
    pub abuse_ttl: i64,
    pub shodan_ttl: i64,
    pub ptr_ttl: i64,
    pub ipapi_ttl: i64,
    pub ipinfo_ttl: i64,
}

impl IpEntry {
    pub fn new(ip: &str) -> Self {
        Self {
            ip: ip.to_string(),
            country: None, city: None, latitude: None, longitude: None, asn_org: None,
            isp: None, abuse_score: None, abuse_reports: None, abuse_country: None,
            usage_type: None, domain: None, is_tor: None,
            shodan_ports: None, shodan_vulns: None, shodan_hostnames: None, shodan_tags: None,
            ptr: None,
            is_vpn: None, is_proxy: None, is_datacenter: None, is_crawler: None,
            ipinfo_city: None, ipinfo_region: None, ipinfo_country: None,
            ipinfo_latitude: None, ipinfo_longitude: None, ipinfo_org: None,
            ipinfo_timezone: None, ipinfo_hostname: None, anycast: None,
            geoip_country_code: None, geoip_timezone: None,
            cached_at: 0, abuse_ttl: 0, shodan_ttl: 0, ptr_ttl: 0, ipapi_ttl: 0, ipinfo_ttl: 0,
        }
    }
}

const CREATE_SQL: &str =
    "CREATE TABLE IF NOT EXISTS ips (
        ip TEXT PRIMARY KEY,
        country TEXT,
        city TEXT,
        latitude REAL,
        longitude REAL,
        asn_org TEXT,
        isp TEXT,
        abuse_score INTEGER,
        abuse_reports INTEGER,
        abuse_country TEXT,
        usage_type TEXT,
        domain TEXT,
        is_tor INTEGER,
        shodan_ports TEXT,
        shodan_vulns TEXT,
        shodan_hostnames TEXT,
        shodan_tags TEXT,
        ptr TEXT,
        is_vpn INTEGER,
        is_proxy INTEGER,
        is_datacenter INTEGER,
        is_crawler INTEGER,
        ipinfo_city TEXT,
        ipinfo_region TEXT,
        ipinfo_country TEXT,
        ipinfo_latitude REAL,
        ipinfo_longitude REAL,
        ipinfo_org TEXT,
        ipinfo_timezone TEXT,
        ipinfo_hostname TEXT,
        anycast INTEGER,
        geoip_country_code TEXT,
        geoip_timezone TEXT,
        cached_at INTEGER NOT NULL DEFAULT 0,
        abuse_ttl INTEGER NOT NULL DEFAULT 0,
        shodan_ttl INTEGER NOT NULL DEFAULT 0,
        ptr_ttl INTEGER NOT NULL DEFAULT 0,
        ipapi_ttl INTEGER NOT NULL DEFAULT 0,
        ipinfo_ttl INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS api_calls (
        date TEXT NOT NULL,
        provider TEXT NOT NULL,
        count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (date, provider)
    );";

const UPSERT_SQL: &str =
    "INSERT INTO ips (
        ip, country, city, latitude, longitude, asn_org, isp,
        abuse_score, abuse_reports, abuse_country, usage_type, domain, is_tor,
        shodan_ports, shodan_vulns, shodan_hostnames, shodan_tags, ptr,
        is_vpn, is_proxy, is_datacenter, is_crawler,
        ipinfo_city, ipinfo_region, ipinfo_country, ipinfo_latitude, ipinfo_longitude,
        ipinfo_org, ipinfo_timezone, ipinfo_hostname, anycast,
        geoip_country_code, geoip_timezone,
        cached_at, abuse_ttl, shodan_ttl, ptr_ttl, ipapi_ttl, ipinfo_ttl)
     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,
             ?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,
             ?34,?35,?36,?37,?38,?39)
     ON CONFLICT(ip) DO UPDATE SET
        country=COALESCE(?2, country), city=COALESCE(?3, city),
        latitude=COALESCE(?4, latitude), longitude=COALESCE(?5, longitude),
        asn_org=COALESCE(?6, asn_org), isp=COALESCE(?7, isp),
        abuse_score=COALESCE(?8, abuse_score), abuse_reports=COALESCE(?9, abuse_reports),
        abuse_country=COALESCE(?10, abuse_country), usage_type=COALESCE(?11, usage_type),
        domain=COALESCE(?12, domain), is_tor=COALESCE(?13, is_tor),
        shodan_ports=COALESCE(?14, shodan_ports), shodan_vulns=COALESCE(?15, shodan_vulns),
        shodan_hostnames=COALESCE(?16, shodan_hostnames), shodan_tags=COALESCE(?17, shodan_tags),
        ptr=COALESCE(?18, ptr),
        is_vpn=COALESCE(?19, is_vpn), is_proxy=COALESCE(?20, is_proxy),
        is_datacenter=COALESCE(?21, is_datacenter), is_crawler=COALESCE(?22, is_crawler),
        ipinfo_city=COALESCE(?23, ipinfo_city), ipinfo_region=COALESCE(?24, ipinfo_region),
        ipinfo_country=COALESCE(?25, ipinfo_country),
        ipinfo_latitude=COALESCE(?26, ipinfo_latitude), ipinfo_longitude=COALESCE(?27, ipinfo_longitude),
        ipinfo_org=COALESCE(?28, ipinfo_org), ipinfo_timezone=COALESCE(?29, ipinfo_timezone),
        ipinfo_hostname=COALESCE(?30, ipinfo_hostname), anycast=COALESCE(?31, anycast),
        geoip_country_code=COALESCE(?32, geoip_country_code),
        geoip_timezone=COALESCE(?33, geoip_timezone),
        cached_at=?34,
        abuse_ttl=CASE WHEN ?35 > 0 THEN ?35 ELSE abuse_ttl END,
        shodan_ttl=CASE WHEN ?36 > 0 THEN ?36 ELSE shodan_ttl END,
        ptr_ttl=CASE WHEN ?37 > 0 THEN ?37 ELSE ptr_ttl END,
        ipapi_ttl=CASE WHEN ?38 > 0 THEN ?38 ELSE ipapi_ttl END,
        ipinfo_ttl=CASE WHEN ?39 > 0 THEN ?39 ELSE ipinfo_ttl END";

fn row_to_entry(row: &rusqlite::Row) -> rusqlite::Result<IpEntry> {
    Ok(IpEntry {
        ip: row.get(0)?,
        country: row.get(1)?,
        city: row.get(2)?,
        latitude: row.get(3)?,
        longitude: row.get(4)?,
        asn_org: row.get(5)?,
        isp: row.get(6)?,
        abuse_score: row.get(7)?,
        abuse_reports: row.get(8)?,
        abuse_country: row.get(9)?,
        usage_type: row.get(10)?,
        domain: row.get(11)?,
        is_tor: row.get::<_, Option<bool>>(12)?,
        shodan_ports: row.get(13)?,
        shodan_vulns: row.get(14)?,
        shodan_hostnames: row.get(15)?,
        shodan_tags: row.get(16)?,
        ptr: row.get(17)?,
        is_vpn: row.get::<_, Option<bool>>(18)?,
        is_proxy: row.get::<_, Option<bool>>(19)?,
        is_datacenter: row.get::<_, Option<bool>>(20)?,
        is_crawler: row.get::<_, Option<bool>>(21)?,
        ipinfo_city: row.get(22)?,
        ipinfo_region: row.get(23)?,
        ipinfo_country: row.get(24)?,
        ipinfo_latitude: row.get(25)?,
        ipinfo_longitude: row.get(26)?,
        ipinfo_org: row.get(27)?,
        ipinfo_timezone: row.get(28)?,
        ipinfo_hostname: row.get(29)?,
        anycast: row.get::<_, Option<bool>>(30)?,
        geoip_country_code: row.get(31)?,
        geoip_timezone: row.get(32)?,
        cached_at: row.get(33)?,
        abuse_ttl: row.get(34)?,
        shodan_ttl: row.get(35)?,
        ptr_ttl: row.get(36)?,
        ipapi_ttl: row.get(37)?,
        ipinfo_ttl: row.get(38)?,
    })
}

impl Cache {
    pub fn open(path: &str) -> Self {
        if let Some(parent) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let conn = Connection::open(path).expect("failed to open database");
        conn.execute_batch(CREATE_SQL).expect("failed to create tables");
        Cache { conn }
    }

    pub fn get(&self, ip: &str) -> Option<IpEntry> {
        self.conn.query_row("SELECT * FROM ips WHERE ip = ?1", [ip], row_to_entry).ok()
    }

    pub fn upsert(&self, e: &IpEntry) {
        if let Err(err) = self.conn.execute(
            UPSERT_SQL,
            rusqlite::params![
                e.ip, e.country, e.city, e.latitude, e.longitude, e.asn_org, e.isp,
                e.abuse_score, e.abuse_reports, e.abuse_country, e.usage_type, e.domain, e.is_tor,
                e.shodan_ports, e.shodan_vulns, e.shodan_hostnames, e.shodan_tags, e.ptr,
                e.is_vpn, e.is_proxy, e.is_datacenter, e.is_crawler,
                e.ipinfo_city, e.ipinfo_region, e.ipinfo_country,
                e.ipinfo_latitude, e.ipinfo_longitude, e.ipinfo_org,
                e.ipinfo_timezone, e.ipinfo_hostname, e.anycast,
                e.geoip_country_code, e.geoip_timezone,
                e.cached_at, e.abuse_ttl, e.shodan_ttl, e.ptr_ttl, e.ipapi_ttl, e.ipinfo_ttl,
            ],
        ) {
            tracing::error!(ip = e.ip, error = %err, "failed to upsert IP entry");
        }
    }

    pub fn top_abusive(&self, limit: u32) -> Vec<IpEntry> {
        let mut stmt = self.conn.prepare(
            "SELECT * FROM ips WHERE abuse_score IS NOT NULL ORDER BY abuse_score DESC, abuse_reports DESC LIMIT ?1"
        ).unwrap();
        stmt.query_map([limit], row_to_entry)
            .unwrap()
            .filter_map(|r| r.ok())
            .collect()
    }

    pub fn ip_counts(&self) -> (i64, i64) {
        let total: i64 = self.conn.query_row("SELECT COUNT(*) FROM ips", [], |r| r.get(0)).unwrap_or(0);
        let enriched: i64 = self.conn.query_row("SELECT COUNT(*) FROM ips WHERE abuse_score IS NOT NULL", [], |r| r.get(0)).unwrap_or(0);
        (total, enriched)
    }

    pub fn increment_api_calls(&self, provider: &str) {
        let today = day_key();
        if let Err(err) = self.conn.execute(
            "INSERT INTO api_calls (date, provider, count) VALUES (?1, ?2, 1) ON CONFLICT(date, provider) DO UPDATE SET count = count + 1",
            rusqlite::params![today, provider],
        ) {
            tracing::error!(provider, error = %err, "failed to increment api call counter");
        }
    }

    pub fn api_calls_today(&self, provider: &str) -> u32 {
        let today = day_key();
        self.conn.query_row(
            "SELECT count FROM api_calls WHERE date = ?1 AND provider = ?2",
            rusqlite::params![today, provider],
            |r| r.get(0),
        ).unwrap_or(0)
    }

    pub fn all_api_calls_today(&self) -> Vec<(String, u32)> {
        let today = day_key();
        let mut stmt = self.conn.prepare(
            "SELECT provider, count FROM api_calls WHERE date = ?1"
        ).unwrap();
        stmt.query_map([&today], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect()
    }

    pub fn is_healthy(&self) -> bool {
        self.conn.execute_batch("SELECT 1").is_ok()
    }
}

fn day_key() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    format!("day-{}", secs / 86400)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cache() -> Cache {
        Cache::open(":memory:")
    }

    #[test]
    fn get_missing_returns_none() {
        let cache = test_cache();
        assert!(cache.get("1.2.3.4").is_none());
    }

    #[test]
    fn upsert_and_get() {
        let cache = test_cache();
        let mut entry = IpEntry::new("1.2.3.4");
        entry.country = Some("United States".into());
        entry.abuse_score = Some(50);
        entry.cached_at = 1000;
        cache.upsert(&entry);

        let got = cache.get("1.2.3.4").unwrap();
        assert_eq!(got.ip, "1.2.3.4");
        assert_eq!(got.country.as_deref(), Some("United States"));
        assert_eq!(got.abuse_score, Some(50));
        assert_eq!(got.cached_at, 1000);
    }

    #[test]
    fn upsert_coalesce_preserves_existing() {
        let cache = test_cache();
        let mut e1 = IpEntry::new("1.2.3.4");
        e1.abuse_score = Some(80);
        e1.isp = Some("Google LLC".into());
        e1.cached_at = 1000;
        cache.upsert(&e1);

        let mut e2 = IpEntry::new("1.2.3.4");
        e2.country = Some("US".into());
        e2.abuse_score = None; // should not overwrite
        e2.isp = None;         // should not overwrite
        e2.cached_at = 2000;
        cache.upsert(&e2);

        let got = cache.get("1.2.3.4").unwrap();
        assert_eq!(got.country.as_deref(), Some("US"));
        assert_eq!(got.abuse_score, Some(80));
        assert_eq!(got.isp.as_deref(), Some("Google LLC"));
        assert_eq!(got.cached_at, 2000);
    }

    #[test]
    fn upsert_ttl_preserves_when_zero() {
        let cache = test_cache();
        let mut e1 = IpEntry::new("1.2.3.4");
        e1.abuse_ttl = 999999;
        e1.cached_at = 1000;
        cache.upsert(&e1);

        let mut e2 = IpEntry::new("1.2.3.4");
        e2.abuse_ttl = 0; // should not overwrite
        e2.cached_at = 2000;
        cache.upsert(&e2);

        let got = cache.get("1.2.3.4").unwrap();
        assert_eq!(got.abuse_ttl, 999999);
    }

    #[test]
    fn top_abusive_ordering() {
        let cache = test_cache();
        for (ip, score, reports) in [("1.0.0.1", 30, 5), ("2.0.0.2", 90, 100), ("3.0.0.3", 90, 50)] {
            let mut entry = IpEntry::new(ip);
            entry.abuse_score = Some(score);
            entry.abuse_reports = Some(reports);
            entry.cached_at = 1000;
            cache.upsert(&entry);
        }

        let top = cache.top_abusive(2);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].ip, "2.0.0.2"); // score 90, 100 reports
        assert_eq!(top[1].ip, "3.0.0.3"); // score 90, 50 reports
    }

    #[test]
    fn top_abusive_excludes_unscored() {
        let cache = test_cache();
        let mut scored = IpEntry::new("1.0.0.1");
        scored.abuse_score = Some(50);
        scored.cached_at = 1000;
        cache.upsert(&scored);

        let mut unscored = IpEntry::new("2.0.0.2");
        unscored.cached_at = 1000;
        cache.upsert(&unscored);

        let top = cache.top_abusive(10);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].ip, "1.0.0.1");
    }

    #[test]
    fn api_calls_per_provider() {
        let cache = test_cache();
        cache.increment_api_calls("abuseipdb");
        cache.increment_api_calls("abuseipdb");
        cache.increment_api_calls("ipapi");

        assert_eq!(cache.api_calls_today("abuseipdb"), 2);
        assert_eq!(cache.api_calls_today("ipapi"), 1);
        assert_eq!(cache.api_calls_today("shodan"), 0);
    }

    #[test]
    fn all_api_calls_today_lists_providers() {
        let cache = test_cache();
        cache.increment_api_calls("abuseipdb");
        cache.increment_api_calls("ipinfo");

        let all = cache.all_api_calls_today();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn ip_counts() {
        let cache = test_cache();
        let mut e1 = IpEntry::new("1.0.0.1");
        e1.abuse_score = Some(50);
        e1.cached_at = 1;
        cache.upsert(&e1);

        let mut e2 = IpEntry::new("2.0.0.2");
        e2.cached_at = 1;
        cache.upsert(&e2);

        let (total, enriched) = cache.ip_counts();
        assert_eq!(total, 2);
        assert_eq!(enriched, 1);
    }

    #[test]
    fn is_healthy() {
        assert!(test_cache().is_healthy());
    }

    #[test]
    fn column_count_consistency() {
        let cache = test_cache();
        let mut entry = IpEntry::new("1.2.3.4");
        entry.cached_at = 1;
        cache.upsert(&entry);
        let got = cache.get("1.2.3.4").unwrap();
        assert_eq!(got.ip, "1.2.3.4");
    }

    #[test]
    fn ptr_empty_sentinel() {
        let cache = test_cache();
        let mut entry = IpEntry::new("1.2.3.4");
        entry.ptr = Some("".into());
        entry.cached_at = 1;
        cache.upsert(&entry);

        let got = cache.get("1.2.3.4").unwrap();
        assert_eq!(got.ptr.as_deref(), Some(""));
    }
}
