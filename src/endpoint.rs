//! An endpoint is an address someone else chose: it must not lead into the operator's network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, bail, ensure};
use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::token::MAX_ENDPOINT;

/// Checks all of `endpoint` but where its host resolves to, which is [`PublicResolver`]'s work.
pub fn parse(endpoint: &str, allow_private: bool) -> anyhow::Result<Url> {
    ensure!(
        endpoint.len() <= MAX_ENDPOINT,
        "the endpoint is over {MAX_ENDPOINT} bytes"
    );
    let url = Url::parse(endpoint).context("the endpoint is not a URL")?;
    match url.scheme() {
        "https" => {}
        "http" if allow_private => {}
        _ => bail!("the endpoint is not an https URL"),
    }
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "the endpoint has credentials"
    );
    let host = url.host_str().context("the endpoint has no host")?;
    if !allow_private {
        // An address needs no resolver, so none would check it.
        if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse() {
            ensure!(is_public(ip), "the endpoint is not on a public address");
        }
    }
    Ok(url)
}

/// Gives the connection only the addresses that were checked, so a name cannot change in between.
pub struct PublicResolver {
    pub allow_private: bool,
}

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private = self.allow_private;
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let allowed: Vec<SocketAddr> = found
                .filter(|a| allow_private || is_public(a.ip()))
                .collect();
            if allowed.is_empty() {
                return Err("the host has no public address".into());
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

/// The special-purpose blocks of IANA that are not globally reachable.
fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (18..20).contains(&b))
        || (a == 192 && b == 0 && c == 0))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, c, d, .., g, h] = ip.segments();
    let v4 = |high: u16, low: u16| {
        let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
        is_public_v4(Ipv4Addr::new(a, b, c, d))
    };
    match (a, b) {
        // 6to4 and NAT64 lead to the IPv4 address they hold.
        (0x2002, _) => v4(b, c),
        (0x64, 0xff9b) => c == 0 && d == 0 && v4(g, h),
        // IETF protocol assignments, Teredo among them, and documentation.
        (0x2001, 0..0x200) | (0x2001, 0xdb8) => false,
        (0x3fff, 0..0x1000) => false,
        _ => a & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_public_addresses() {
        for ip in [
            "1.1.1.1",
            "159.203.148.75",
            "2606:4700::1111",
            "64:ff9b::101:101",
            "2002:101:101::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:10.0.0.1",
            "::ffff:1.1.1.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "2001::1",
            "2001:db8::1",
            "2002:a00:1::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn checks_the_url() {
        assert!(parse("https://ntfy.sh/upAbC?up=1", false).is_ok());
        assert!(parse("https://1.1.1.1/up", false).is_ok());
        for endpoint in [
            "http://ntfy.sh/up",
            "https://127.0.0.1/up",
            "https://2130706433/up",
            "https://0x7f.1/up",
            "https://[::1]/up",
            "https://[::ffff:127.0.0.1]/up",
            "https://me:secret@ntfy.sh/up",
            "ftp://ntfy.sh/up",
            "ntfy.sh/up",
            "",
            &format!("https://ntfy.sh/{}", "a".repeat(MAX_ENDPOINT)),
        ] {
            assert!(parse(endpoint, false).is_err(), "{endpoint}");
        }
        assert!(parse("http://192.168.1.10:8080/up", true).is_ok());
        assert!(parse("ftp://192.168.1.10/up", true).is_err());
    }

    #[tokio::test]
    async fn a_name_that_leads_home_has_no_address() {
        let name = || "localhost".parse::<Name>().unwrap();
        assert!(
            PublicResolver {
                allow_private: false
            }
            .resolve(name())
            .await
            .is_err()
        );
        assert!(
            PublicResolver {
                allow_private: true
            }
            .resolve(name())
            .await
            .unwrap()
            .next()
            .is_some()
        );
    }
}
