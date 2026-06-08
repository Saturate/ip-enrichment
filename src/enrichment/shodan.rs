use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct ShodanResult {
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub vulns: Vec<String>,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

pub async fn lookup(client: &reqwest::Client, ip: &str) -> Option<ShodanResult> {
    let url = format!("https://internetdb.shodan.io/{ip}");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() { return None; }
    resp.json().await.ok()
}
