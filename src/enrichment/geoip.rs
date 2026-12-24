use maxminddb::{geoip2, Reader};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use crate::AppState;

const MAX_DOWNLOAD_SIZE: usize = 150 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

pub struct GeoIP {
    city: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

pub struct GeoResult {
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: Option<String>,
}

fn best_name(names: &geoip2::Names) -> Option<String> {
    names.english
        .or(names.french)
        .or(names.german)
        .or(names.spanish)
        .map(|s| s.to_string())
}

impl GeoIP {
    pub fn load(dir: &str) -> Option<Self> {
        let city_path = Path::new(dir).join("GeoLite2-City.mmdb");
        let asn_path = Path::new(dir).join("GeoLite2-ASN.mmdb");

        let city = Reader::open_readfile(&city_path).ok();
        let asn = Reader::open_readfile(&asn_path).ok();

        if city.is_none() && asn.is_none() {
            tracing::warn!("no GeoIP databases found in {dir}");
            return None;
        }
        Some(GeoIP { city, asn })
    }

    pub fn lookup_city(&self, ip: &IpAddr) -> GeoResult {
        let empty = GeoResult {
            country: None, country_code: None, city: None,
            latitude: None, longitude: None, timezone: None,
        };
        let Some(ref reader) = self.city else { return empty };
        let Ok(result) = reader.lookup(*ip) else { return empty };
        let Ok(Some(city)) = result.decode::<geoip2::City>() else { return empty };

        GeoResult {
            country: best_name(&city.country.names),
            country_code: city.country.iso_code.map(|s| s.to_string()),
            city: best_name(&city.city.names),
            latitude: city.location.latitude,
            longitude: city.location.longitude,
            timezone: city.location.time_zone.map(|s| s.to_string()),
        }
    }

    pub fn lookup_asn(&self, ip: &IpAddr) -> Option<String> {
        let reader = self.asn.as_ref()?;
        let result = reader.lookup(*ip).ok()?;
        let asn = result.decode::<geoip2::Asn>().ok()??;
        asn.autonomous_system_organization.map(|s| s.to_string())
    }
}

pub async fn auto_update_loop(state: Arc<AppState>) {
    let dir = state.cfg.providers.geoip.data_dir.clone();
    let interval = (crate::config::parse_duration(&state.cfg.providers.geoip.update_interval) as u64).max(3600);

    if state.geoip.read().await.is_none() {
        tracing::info!("GeoIP databases missing, downloading");
        if download_and_reload(&state, &dir).await {
            tracing::info!("GeoIP databases ready");
        }
    }

    loop {
        tokio::time::sleep(tokio::time::Duration::from_secs(interval)).await;
        tracing::info!("updating GeoIP databases");
        download_and_reload(&state, &dir).await;
    }
}

async fn download_and_reload(state: &Arc<AppState>, dir: &str) -> bool {
    if download_db(&state.client, dir, "City").await
        && download_db(&state.client, dir, "ASN").await
        && let Some(new_geoip) = GeoIP::load(dir)
    {
        *state.geoip.write().await = Some(new_geoip);
        tracing::info!("GeoIP databases reloaded");
        return true;
    }
    false
}

async fn download_db(client: &reqwest::Client, dir: &str, db_type: &str) -> bool {
    let url = format!(
        "https://raw.githubusercontent.com/wp-statistics/GeoLite2-{db_type}/master/GeoLite2-{db_type}.mmdb.gz"
    );
    let dest = Path::new(dir).join(format!("GeoLite2-{db_type}.mmdb"));

    match client.get(&url).timeout(DOWNLOAD_TIMEOUT).send().await {
        Ok(resp) => {
            if !resp.status().is_success() {
                tracing::error!(db_type, status = %resp.status(), "GeoIP download failed");
                return false;
            }
            if let Some(len) = resp.content_length()
                && len as usize > MAX_DOWNLOAD_SIZE
            {
                tracing::error!(db_type, size = len, "GeoIP download exceeds size limit");
                return false;
            }
            let bytes = match resp.bytes().await {
                Ok(bytes) => bytes,
                Err(e) => {
                    tracing::error!(db_type, error = %e, "GeoIP download did not complete");
                    return false;
                }
            };
            if bytes.len() > MAX_DOWNLOAD_SIZE {
                tracing::error!(db_type, size = bytes.len(), "GeoIP download exceeds size limit");
                return false;
            }
            use flate2::read::GzDecoder;
            use std::io::Read;
            let decoder = GzDecoder::new(&bytes[..]);
            let mut decompressed = Vec::new();
            if let Err(e) = decoder.take(MAX_DOWNLOAD_SIZE as u64).read_to_end(&mut decompressed) {
                tracing::error!(db_type, error = %e, "GeoIP download is not valid gzip");
                return false;
            }
            let tmp = dest.with_extension("mmdb.tmp");
            let written = std::fs::create_dir_all(dir)
                .and_then(|()| std::fs::write(&tmp, &decompressed))
                .and_then(|()| std::fs::rename(&tmp, &dest));
            if let Err(e) = written {
                tracing::error!(db_type, error = %e, path = %dest.display(), "could not save GeoIP database");
                return false;
            }
            tracing::info!(db_type, "GeoIP database updated");
            return true;
        }
        Err(e) => tracing::error!(db_type, error = %e, "failed to download GeoIP database"),
    }
    false
}
