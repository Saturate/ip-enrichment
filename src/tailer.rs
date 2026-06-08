use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader, SeekFrom};
use tokio::fs::File;
use tokio::time::{sleep, Duration};
use crate::AppState;
use crate::enrichment;

pub async fn tail_access_log(state: Arc<AppState>) {
    let path = &state.cfg.server.log_path;
    let status_codes = &state.cfg.server.status_codes;
    let patterns: Vec<String> = status_codes.iter().map(|c| format!(" {c} ")).collect();

    tracing::info!(?status_codes, "filtering for status codes");

    loop {
        match File::open(path).await {
            Ok(mut file) => {
                tracing::info!(path, "tailing access log");
                if let Err(e) = file.seek(SeekFrom::End(0)).await {
                    tracing::warn!(error = %e, "failed to seek to end of log");
                }
                let reader = BufReader::new(file);
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(ip) = extract_ip_for_status(&line, &patterns) {
                        let permit = state.enrichment_semaphore.clone().acquire_owned().await;
                        let Ok(_permit) = permit else { continue };
                        let state = Arc::clone(&state);
                        let ip = ip.to_string();
                        tokio::spawn(async move {
                            enrichment::enrich_ip(&state, &ip).await;
                            drop(_permit);
                        });
                    }
                }
            }
            Err(_) => {
                tracing::debug!(path, "access log not found, retrying in 5s");
            }
        }
        sleep(Duration::from_secs(5)).await;
    }
}

fn extract_ip_for_status<'a>(line: &'a str, patterns: &[String]) -> Option<&'a str> {
    if !patterns.iter().any(|p| line.contains(p.as_str())) {
        return None;
    }
    let candidate = line.split_whitespace().next()?;
    candidate.parse::<IpAddr>().ok()?;
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterns(codes: &[u16]) -> Vec<String> {
        codes.iter().map(|c| format!(" {c} ")).collect()
    }

    #[test]
    fn extracts_ipv4_on_403() {
        let p = patterns(&[403]);
        assert_eq!(
            extract_ip_for_status(r#"1.2.3.4 - - [08/Jun/2026] "GET / HTTP/1.1" 403 0"#, &p),
            Some("1.2.3.4")
        );
    }

    #[test]
    fn extracts_ipv6_on_403() {
        let p = patterns(&[403]);
        assert_eq!(
            extract_ip_for_status(r#"2001:db8::1 - - [08/Jun/2026] "GET / HTTP/1.1" 403 0"#, &p),
            Some("2001:db8::1")
        );
    }

    #[test]
    fn ignores_non_matching_status() {
        let p = patterns(&[403]);
        assert_eq!(
            extract_ip_for_status(r#"1.2.3.4 - - [08/Jun/2026] "GET / HTTP/1.1" 200 1234"#, &p),
            None
        );
    }

    #[test]
    fn rejects_invalid_ip() {
        let p = patterns(&[403]);
        assert_eq!(
            extract_ip_for_status(r#"not-an-ip - - [08/Jun/2026] "GET / HTTP/1.1" 403 0"#, &p),
            None
        );
    }

    #[test]
    fn multiple_status_codes() {
        let p = patterns(&[403, 429, 444]);
        assert!(extract_ip_for_status(r#"1.2.3.4 - - [] "GET /" 429 0"#, &p).is_some());
        assert!(extract_ip_for_status(r#"1.2.3.4 - - [] "GET /" 444 0"#, &p).is_some());
        assert!(extract_ip_for_status(r#"1.2.3.4 - - [] "GET /" 200 0"#, &p).is_none());
    }

    #[test]
    fn empty_line() {
        let p = patterns(&[403]);
        assert_eq!(extract_ip_for_status("", &p), None);
    }
}
