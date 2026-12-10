//! The request lifecycle every public request runs through: a request filter
//! that may answer directly, then an upstream choice, then a forward.
//!
//! This replaces the `bedrock::{Proxy, ProxyHttp, Session, Upstream}` set. The
//! upstream call is `servelet-client`; the types are `servelet-core`'s.

use std::net::IpAddr;
use std::sync::OnceLock;

use servelet_client::Client;
use servelet_core::{HeaderValue, Request, Response, StatusCode};

/// The networks whose direct peer is believed when it sets `X-Forwarded-For` itself.
///
/// Empty (the default) trusts nobody: every inbound `X-Forwarded-For`/`X-Real-IP`/`Forwarded`
/// is dropped and the header is written from the socket peer alone. A trusted entry keeps the
/// chain the trusted proxy sent and appends the proxy's own address, which is what a chain of
/// proxies is supposed to look like. Parsed from `EDGE_LB_TRUSTED_PROXIES`
/// (`10.0.0.0/8,192.168.1.5`, an address alone meaning a single host).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    nets: Vec<(IpAddr, u8)>,
}

impl TrustedProxies {
    /// Parse a comma-separated list of `ip` or `ip/prefix` entries. An empty string is the
    /// default (trust nobody); a malformed entry is an error, never silently ignored.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut nets = Vec::new();
        for entry in spec.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (addr, prefix) = match entry.split_once('/') {
                Some((addr, prefix)) => (addr, Some(prefix)),
                None => (entry, None),
            };
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| format!("'{addr}' is not an IP address"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let prefix = match prefix {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_| format!("'{p}' is not a prefix length"))?,
                None => max,
            };
            if prefix > max {
                return Err(format!("prefix /{prefix} is longer than /{max} for {ip}"));
            }
            nets.push((ip, prefix));
        }
        Ok(TrustedProxies { nets })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    /// Whether `ip` is inside one of the configured networks.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|&(net, prefix)| match (net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let (net, ip) = (u32::from(net), u32::from(ip));
                prefix == 0 || (net >> (32 - prefix)) == (ip >> (32 - prefix))
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let (net, ip) = (u128::from(net), u128::from(ip));
                prefix == 0 || (net >> (128 - prefix)) == (ip >> (128 - prefix))
            }
            _ => false,
        })
    }
}

/// One origin a request is forwarded to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
}

impl Upstream {
    pub fn http(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

/// One public request in flight. The request filter answers it with
/// [`Session::set_resp`]; otherwise it is forwarded to an [`Upstream`].
pub struct Session {
    req: Request,
    resp: Option<Response>,
}

impl Session {
    pub fn new(req: Request) -> Self {
        Self { req, resp: None }
    }

    pub fn req_header(&self) -> &Request {
        &self.req
    }

    pub fn set_resp(&mut self, resp: Response) {
        self.resp = Some(resp);
    }

    pub fn into_response(self) -> Response {
        self.resp.unwrap_or_else(|| {
            Response::new(StatusCode::BAD_GATEWAY, "the edge produced no response")
        })
    }
}

/// The outbound client is shared: its connection pool is what keeps keep-alive
/// connections to the origins warm across requests.
fn client() -> &'static Client {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    CLIENT.get_or_init(Client::new)
}

/// Forward the session's request to `upstream` and return its response. The
/// request's `Host` header is kept, so virtual hosts on the origin still match.
///
/// Forwarding headers (`X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`,
/// `X-Forwarded-Port`, `X-Real-IP`, `Forwarded`) are never passed through from the client:
/// `X-Forwarded-For` is rebuilt from the socket peer, and the chain a client sent is kept only
/// when that peer is in `trusted` (see [`TrustedProxies`]).
pub async fn forward(
    session: &Session,
    upstream: &Upstream,
    trusted: &TrustedProxies,
) -> Result<Response, String> {
    let req = session.req_header();
    let url = format!(
        "http://{}:{}{}",
        upstream.host,
        upstream.port,
        req.uri().path_and_query()
    );

    let peer = req.peer_addr().map(|a| a.ip());
    let client_chain = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);

    let mut outbound = client().request(req.method().clone(), url);
    for (name, value) in req.headers().iter() {
        if crate::is_hop_by_hop(name) {
            continue;
        }
        // Host stays (virtual hosts); the forwarding headers are rewritten below.
        if crate::is_forwarding_owned(name) {
            continue;
        }
        outbound = outbound.header(name.to_string(), value.clone());
    }
    if let Some(ip) = peer {
        let forwarded = match client_chain {
            Some(chain) if trusted.contains(ip) => format!("{chain}, {ip}"),
            _ => ip.to_string(),
        };
        outbound = outbound.header(
            "x-forwarded-for",
            forwarded
                .parse::<HeaderValue>()
                .expect("an IP chain is a legal header value"),
        );
    }
    let upstream_resp = outbound
        .body(req.body().to_vec())
        .send()
        .await
        .map_err(|e| format!("upstream {}:{}: {e}", upstream.host, upstream.port))?;

    let status = upstream_resp.status();
    let headers: Vec<(String, HeaderValue)> = upstream_resp
        .headers()
        .iter()
        .filter(|(name, _)| !crate::is_hop_by_hop(name))
        .map(|(name, value)| (name.to_string(), value.clone()))
        .collect();
    let body = upstream_resp.bytes().await;

    let mut resp = Response::new(status, body);
    for (name, value) in headers {
        resp.headers_mut().insert(name, value);
    }
    Ok(resp)
}

#[cfg(test)]
mod trusted_proxies_tests {
    #![expect(clippy::unwrap_used, reason = "test code: deterministic assertions")]

    use super::TrustedProxies;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_trusts_nobody() {
        let t = TrustedProxies::default();
        assert!(t.is_empty());
        assert!(!t.contains(ip("127.0.0.1")));
        assert!(!t.contains(ip("10.0.0.1")));
    }

    #[test]
    fn a_bare_address_is_one_host() {
        let t = TrustedProxies::parse("192.168.1.5").unwrap();
        assert!(t.contains(ip("192.168.1.5")));
        assert!(!t.contains(ip("192.168.1.6")));
    }

    #[test]
    fn prefixes_match_inside_the_network_only() {
        let t = TrustedProxies::parse("10.0.0.0/8, 2001:db8::/32").unwrap();
        assert!(t.contains(ip("10.255.255.255")));
        assert!(!t.contains(ip("11.0.0.1")));
        assert!(t.contains(ip("2001:db8::1")));
        assert!(!t.contains(ip("2001:db9::1")));
        // A v6 source is never matched by a v4 network, even when the bytes agree.
        assert!(!t.contains(ip("::ffff:10.0.0.1")));
    }

    #[test]
    fn a_zero_prefix_is_everything_of_that_family() {
        let t = TrustedProxies::parse("0.0.0.0/0").unwrap();
        assert!(t.contains(ip("203.0.113.7")));
        assert!(!t.contains(ip("2001:db8::1")));
    }

    #[test]
    fn malformed_entries_are_errors_not_silence() {
        assert!(TrustedProxies::parse("not-an-ip").is_err());
        assert!(TrustedProxies::parse("10.0.0.0/33").is_err());
        assert!(TrustedProxies::parse("10.0.0.0/x").is_err());
    }
}
