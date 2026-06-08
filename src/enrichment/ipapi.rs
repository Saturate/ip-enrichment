use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct IpapiResult {
    #[serde(default)]
    pub is_vpn: bool,
    #[serde(default)]
    pub is_proxy: bool,
    #[serde(default)]
    pub is_datacenter: bool,
    #[serde(default)]
    pub is_crawler: bool,
    #[serde(default)]
    pub is_tor: bool,
}

pub async fn lookup(client: &reqwest::Client, ip: &str) -> Option<IpapiResult> {
    let url = format!("https://api.ipapi.is/?q={ip}&fields=is_vpn,is_proxy,is_datacenter,is_crawler,is_tor");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() { return None; }
    resp.json().await.ok()
}
