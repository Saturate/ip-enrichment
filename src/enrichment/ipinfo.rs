use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct IpinfoResult {
    pub hostname: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub loc: Option<String>,
    pub org: Option<String>,
    pub timezone: Option<String>,
    #[serde(default)]
    pub anycast: bool,
}

pub async fn lookup(client: &reqwest::Client, api_key: &str, ip: &str) -> Option<IpinfoResult> {
    let url = format!("https://ipinfo.io/{ip}");
    let resp = client
        .get(&url)
        .bearer_auth(api_key)
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() { return None; }
    resp.json().await.ok()
}
