use hickory_resolver::TokioResolver;
use std::net::IpAddr;

pub async fn lookup(resolver: &TokioResolver, ip: &str) -> Option<String> {
    let addr: IpAddr = ip.parse().ok()?;
    let result = resolver.reverse_lookup(addr).await.ok()?;
    result.answers().first().map(|r| {
        r.data.to_string().trim_end_matches('.').to_string()
    })
}
