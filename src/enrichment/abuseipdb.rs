use serde::Deserialize;

#[derive(Debug)]
pub struct AbuseResult {
    pub score: i32,
    pub reports: i32,
    pub country_code: String,
    pub usage_type: String,
    pub isp: String,
    pub domain: String,
    pub is_tor: bool,
}

#[derive(Deserialize)]
struct ApiResponse {
    data: ApiData,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiData {
    abuse_confidence_score: i32,
    total_reports: i32,
    country_code: Option<String>,
    usage_type: Option<String>,
    isp: Option<String>,
    domain: Option<String>,
    is_tor: Option<bool>,
}

pub async fn lookup(client: &reqwest::Client, api_key: &str, ip: &str) -> Option<AbuseResult> {
    let resp = client
        .get("https://api.abuseipdb.com/api/v2/check")
        .header("Key", api_key)
        .header("Accept", "application/json")
        .query(&[("ipAddress", ip), ("maxAgeInDays", "90"), ("verbose", "")])
        .send()
        .await
        .ok()?;

    if !resp.status().is_success() { return None; }
    let data: ApiResponse = resp.json().await.ok()?;
    Some(AbuseResult {
        score: data.data.abuse_confidence_score,
        reports: data.data.total_reports,
        country_code: data.data.country_code.unwrap_or_default(),
        usage_type: data.data.usage_type.unwrap_or_default(),
        isp: data.data.isp.unwrap_or_default(),
        domain: data.data.domain.unwrap_or_default(),
        is_tor: data.data.is_tor.unwrap_or(false),
    })
}
