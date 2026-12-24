// telegateway — Copyright (C) 2026 Rezha Julio
// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-IP CIDR parsing, matching, and webhook ingress allowlist evaluation.
//!
//! Implemented purely on top of `std::net` with zero external dependencies.
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use axum::http::HeaderMap;
use thiserror::Error;

use crate::config::{ConfigError, IngressConfig, ProxyHeader};

/// Telegram's official published webhook source subnets.
///
/// Reference: <https://core.telegram.org/bots/webhooks#the-short-version>.
pub const TELEGRAM_WEBHOOK_CIDRS: &[&str] = &["149.154.160.0/20", "91.108.4.0/22"];

/// Error returned when parsing a CIDR network specification fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CidrParseError {
    /// Input had leading or trailing whitespace.
    #[error("CIDR must not have leading or trailing whitespace")]
    Whitespace,
    /// Input did not contain a `/` prefix separator.
    #[error("CIDR must be in `<ip>/<prefix>` format")]
    MissingPrefix,
    /// Address portion before `/` was not a valid IPv4 or IPv6 address.
    #[error("invalid IP address in CIDR: {0}")]
    InvalidAddress(String),
    /// Prefix length after `/` was not a valid unsigned integer.
    #[error("invalid prefix length in CIDR: {0}")]
    InvalidPrefix(String),
    /// Prefix length exceeded the maximum bit width (32 for IPv4, 128 for IPv6).
    #[error("prefix length {prefix} exceeds maximum {max} for {family}")]
    PrefixOutOfRange {
        /// Parsed prefix length.
        prefix: u16,
        /// Maximum valid prefix length for the address family.
        max: u8,
        /// Address family label (`IPv4` or `IPv6`).
        family: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CidrInner {
    V4 {
        network: u32,
        mask: u32,
        prefix: u8,
    },
    V6 {
        network: u128,
        mask: u128,
        prefix: u8,
    },
}

/// A parsed IPv4 or IPv6 CIDR network block (for example `149.154.160.0/20`
/// or `2001:db8::/32`).
///
/// Host bits are masked off on construction so [`IpCidr::contains`] performs
/// exact canonical prefix matching. IPv4 CIDRs also match IPv4-mapped IPv6
/// addresses (`::ffff:a.b.c.d`) produced by dual-stack sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr(CidrInner);

impl IpCidr {
    /// Returns `true` if `ip` belongs to this CIDR block.
    ///
    /// For IPv4 CIDRs, IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are
    /// unmapped via [`Ipv6Addr::to_ipv4_mapped`] before matching so dual-stack
    /// listeners handle IPv4 peers seamlessly.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.0, ip) {
            (
                CidrInner::V4 {
                    network,
                    mask,
                    prefix: _,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & mask) == network,
            (
                CidrInner::V4 {
                    network,
                    mask,
                    prefix: _,
                },
                IpAddr::V6(v6),
            ) => match v6.to_ipv4_mapped() {
                Some(v4) => (u32::from(v4) & mask) == network,
                None => false,
            },
            (
                CidrInner::V6 {
                    network,
                    mask,
                    prefix: _,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & mask) == network,
            (CidrInner::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }

    /// Canonical network address with host bits cleared.
    pub fn network(&self) -> IpAddr {
        match self.0 {
            CidrInner::V4 { network, .. } => IpAddr::V4(Ipv4Addr::from(network)),
            CidrInner::V6 { network, .. } => IpAddr::V6(Ipv6Addr::from(network)),
        }
    }

    /// Prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6).
    pub fn prefix_len(&self) -> u8 {
        match self.0 {
            CidrInner::V4 { prefix, .. } | CidrInner::V6 { prefix, .. } => prefix,
        }
    }
}

impl FromStr for IpCidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s != s.trim() {
            return Err(CidrParseError::Whitespace);
        }
        let Some((addr_str, prefix_str)) = s.split_once('/') else {
            return Err(CidrParseError::MissingPrefix);
        };
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CidrParseError::InvalidPrefix(prefix_str.to_owned()));
        }
        let ip: IpAddr = addr_str
            .parse()
            .map_err(|_| CidrParseError::InvalidAddress(addr_str.to_owned()))?;
        let prefix_u16: u16 = prefix_str
            .parse()
            .map_err(|_| CidrParseError::InvalidPrefix(prefix_str.to_owned()))?;

        match ip {
            IpAddr::V4(v4) => {
                if prefix_u16 > 32 {
                    return Err(CidrParseError::PrefixOutOfRange {
                        prefix: prefix_u16,
                        max: 32,
                        family: "IPv4",
                    });
                }
                let prefix = prefix_u16 as u8;
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                let network = u32::from(v4) & mask;
                Ok(Self(CidrInner::V4 {
                    network,
                    mask,
                    prefix,
                }))
            }
            IpAddr::V6(v6) => {
                if prefix_u16 > 128 {
                    return Err(CidrParseError::PrefixOutOfRange {
                        prefix: prefix_u16,
                        max: 128,
                        family: "IPv6",
                    });
                }
                let prefix = prefix_u16 as u8;
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                let network = u128::from(v6) & mask;
                Ok(Self(CidrInner::V6 {
                    network,
                    mask,
                    prefix,
                }))
            }
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix_len())
    }
}

/// Source-IP CIDR allowlist for webhook ingress.
///
/// An empty allowlist (`!self.is_enabled()`) permits all source IPs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpAllowlist {
    cidrs: Vec<IpCidr>,
}

impl IpAllowlist {
    /// Build an allowlist from `[ingress]` configuration.
    ///
    /// Includes [`TELEGRAM_WEBHOOK_CIDRS`] when `cfg.telegram_ip_allowlist` is
    /// enabled, plus every CIDR parsed from `cfg.allow_cidrs`.
    pub fn from_config(cfg: &IngressConfig) -> Result<Self, ConfigError> {
        let capacity = cfg.allow_cidrs.len()
            + if cfg.telegram_ip_allowlist {
                TELEGRAM_WEBHOOK_CIDRS.len()
            } else {
                0
            };
        let mut cidrs = Vec::with_capacity(capacity);
        if cfg.telegram_ip_allowlist {
            for raw in TELEGRAM_WEBHOOK_CIDRS {
                cidrs.push(raw.parse::<IpCidr>().expect("built-in Telegram CIDR valid"));
            }
        }
        for raw in &cfg.allow_cidrs {
            let parsed = raw.parse::<IpCidr>().map_err(|err| {
                ConfigError::Validation(format!(
                    "`ingress.allow_cidrs`: invalid CIDR `{raw}`: {err}"
                ))
            })?;
            cidrs.push(parsed);
        }
        Ok(Self { cidrs })
    }

    /// Returns `true` when at least one CIDR is configured and enforcement is active.
    pub fn is_enabled(&self) -> bool {
        !self.cidrs.is_empty()
    }

    /// Returns `true` if the allowlist is disabled or `ip` matches any configured CIDR.
    pub fn allows(&self, ip: IpAddr) -> bool {
        !self.is_enabled() || self.cidrs.iter().any(|cidr| cidr.contains(ip))
    }

    /// Returns the active CIDR list.
    pub fn cidrs(&self) -> &[IpCidr] {
        &self.cidrs
    }

    /// Returns `true` if any configured CIDR has prefix length `0` (such as
    /// `0.0.0.0/0` or `::/0`), matching all addresses of its address family.
    pub fn has_wildcard_cidr(&self) -> bool {
        self.cidrs.iter().any(|cidr| cidr.prefix_len() == 0)
    }
}

/// Runtime webhook ingress policy combining [`IpAllowlist`] and trusted
/// reverse-proxy header configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngressPolicy {
    /// Active source-IP CIDR allowlist.
    pub allowlist: IpAllowlist,
    /// Whether forwarding headers from [`Self::trusted_proxies`] are trusted.
    pub trust_proxy_headers: bool,
    /// CIDRs of reverse proxies whose forwarding headers are honored when
    /// `trust_proxy_headers` is `true`.
    pub trusted_proxies: Vec<IpCidr>,
    /// Which forwarding header (`X-Forwarded-For` or `X-Real-IP`) is inspected
    /// when `trust_proxy_headers` is `true`.
    pub proxy_header: ProxyHeader,
}

impl IngressPolicy {
    /// Build and validate an [`IngressPolicy`] from `[ingress]` configuration.
    ///
    /// Validates every CIDR in `allow_cidrs` and `trusted_proxy_cidrs`, and
    /// requires `trusted_proxy_cidrs` to be non-empty whenever
    /// `trust_proxy_headers` is `true`.
    pub fn from_config(cfg: &IngressConfig) -> Result<Self, ConfigError> {
        let allowlist = IpAllowlist::from_config(cfg)?;
        let mut trusted_proxies = Vec::with_capacity(cfg.trusted_proxy_cidrs.len());
        for raw in &cfg.trusted_proxy_cidrs {
            let parsed = raw.parse::<IpCidr>().map_err(|err| {
                ConfigError::Validation(format!(
                    "`ingress.trusted_proxy_cidrs`: invalid CIDR `{raw}`: {err}"
                ))
            })?;
            trusted_proxies.push(parsed);
        }
        if cfg.trust_proxy_headers && trusted_proxies.is_empty() {
            return Err(ConfigError::Validation(
                "`ingress.trusted_proxy_cidrs` must be non-empty when `ingress.trust_proxy_headers` is true"
                    .to_owned(),
            ));
        }
        Ok(Self {
            allowlist,
            trust_proxy_headers: cfg.trust_proxy_headers,
            trusted_proxies,
            proxy_header: cfg.proxy_header,
        })
    }

    /// Returns `true` when source-IP filtering is active.
    pub fn is_enabled(&self) -> bool {
        self.allowlist.is_enabled()
    }

    /// Returns `true` when `ip` matches any configured trusted reverse-proxy CIDR.
    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|cidr| cidr.contains(ip))
    }

    /// Returns `true` if any configured allowlist CIDR has prefix length `0`
    /// (for example `0.0.0.0/0` or `::/0`), which matches all addresses of
    /// that IP family and effectively disables source-IP filtering.
    pub fn has_wildcard_allow_cidr(&self) -> bool {
        self.allowlist.has_wildcard_cidr()
    }

    /// Returns `true` if any configured trusted reverse-proxy CIDR has prefix
    /// length `0` (for example `0.0.0.0/0` or `::/0`), which trusts forwarded
    /// headers from every peer of that address family.
    pub fn has_wildcard_trusted_proxy(&self) -> bool {
        self.trusted_proxies
            .iter()
            .any(|cidr| cidr.prefix_len() == 0)
    }

    /// Extract the effective client IP from request headers and TCP peer address.
    ///
    /// - When `trust_proxy_headers` is `false`, all forwarding headers are
    ///   ignored and `peer.map(|s| s.ip())` is returned directly.
    /// - When `trust_proxy_headers` is `true`:
    ///   - Forwarding headers are honored **only** if `peer` is `Some(addr)`
    ///     and `addr.ip()` matches [`Self::trusted_proxies`]. Otherwise headers
    ///     are ignored and `peer.map(|s| s.ip())` is returned so direct callers
    ///     cannot spoof forwarding headers.
    ///   - When `peer` is a trusted proxy, **only** the configured
    ///     [`Self::proxy_header`] (`X-Forwarded-For` rightmost entry or
    ///     `X-Real-IP`) is inspected, with no cross-header fallback.
    ///   - If the configured header is absent, `Some(peer_ip)` is returned.
    ///   - If the configured header is present but blank, whitespace-only,
    ///     non-UTF-8, or malformed, `None` is returned (fail-closed -> `403`).
    pub fn extract_client_ip(
        &self,
        headers: &HeaderMap,
        peer: Option<SocketAddr>,
    ) -> Option<IpAddr> {
        if !self.trust_proxy_headers {
            return peer.map(|s| s.ip());
        }

        let peer_ip = peer?.ip();
        if !self.is_trusted_proxy(peer_ip) {
            return Some(peer_ip);
        }

        match self.proxy_header {
            ProxyHeader::XForwardedFor => extract_x_forwarded_for(headers, peer_ip),
            ProxyHeader::XRealIp => extract_x_real_ip(headers, peer_ip),
        }
    }
}

fn extract_x_forwarded_for(headers: &HeaderMap, peer_ip: IpAddr) -> Option<IpAddr> {
    let Some(last) = headers.get_all("x-forwarded-for").iter().next_back() else {
        return Some(peer_ip);
    };
    let raw = last.to_str().ok()?;
    let rightmost = raw.rsplit(',').next()?;
    parse_forwarded_ip(rightmost)
}

fn extract_x_real_ip(headers: &HeaderMap, peer_ip: IpAddr) -> Option<IpAddr> {
    let Some(last) = headers.get_all("x-real-ip").iter().next_back() else {
        return Some(peer_ip);
    };
    let raw = last.to_str().ok()?;
    parse_forwarded_ip(raw)
}

/// Parse an IP token from a forwarding header, accepting bare IPv4/IPv6,
/// bracketed IPv6 (`[2001:db8::1]`), and `SocketAddr` (`1.2.3.4:443` or
/// `[2001:db8::1]:443`).
fn parse_forwarded_ip(raw: &str) -> Option<IpAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|rest| rest.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(v6));
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn trusted_policy(proxy_header: ProxyHeader) -> IngressPolicy {
        IngressPolicy::from_config(&IngressConfig {
            telegram_ip_allowlist: true,
            allow_cidrs: vec![],
            trust_proxy_headers: true,
            trusted_proxy_cidrs: vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()],
            proxy_header,
        })
        .unwrap()
    }

    #[test]
    fn parses_ipv4_cidrs_and_canonicalizes_host_bits() {
        let cidr: IpCidr = "192.168.1.42/24".parse().unwrap();
        assert_eq!(cidr.network(), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)));
        assert_eq!(cidr.prefix_len(), 24);
        assert_eq!(cidr.to_string(), "192.168.1.0/24");
        assert!(cidr.contains("192.168.1.0".parse().unwrap()));
        assert!(cidr.contains("192.168.1.255".parse().unwrap()));
        assert!(!cidr.contains("192.168.2.0".parse().unwrap()));
    }

    #[test]
    fn handles_ipv4_zero_and_32_prefixes() {
        let all: IpCidr = "10.20.30.40/0".parse().unwrap();
        assert_eq!(all.network(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert!(all.contains("0.0.0.0".parse().unwrap()));
        assert!(all.contains("255.255.255.255".parse().unwrap()));
        assert!(!all.contains("2001:db8::1".parse().unwrap()));

        let single: IpCidr = "149.154.167.197/32".parse().unwrap();
        assert!(single.contains("149.154.167.197".parse().unwrap()));
        assert!(!single.contains("149.154.167.198".parse().unwrap()));
    }

    #[test]
    fn parses_ipv6_cidrs_and_boundary_prefixes() {
        let cidr: IpCidr = "2001:db8:abcd::1/32".parse().unwrap();
        assert_eq!(cidr.network(), "2001:db8::".parse::<IpAddr>().unwrap());
        assert_eq!(cidr.prefix_len(), 32);
        assert!(cidr.contains("2001:db8::1".parse().unwrap()));
        assert!(cidr.contains("2001:db8:ffff::ffff".parse().unwrap()));
        assert!(!cidr.contains("2001:db9::1".parse().unwrap()));
        assert!(!cidr.contains("149.154.167.1".parse().unwrap()));

        let all_v6: IpCidr = "::/0".parse().unwrap();
        assert!(all_v6.contains("::1".parse().unwrap()));
        assert!(all_v6.contains("fe80::1".parse().unwrap()));
        assert!(!all_v6.contains("127.0.0.1".parse().unwrap()));

        let loopback_v6: IpCidr = "::1/128".parse().unwrap();
        assert!(loopback_v6.contains("::1".parse().unwrap()));
        assert!(!loopback_v6.contains("::2".parse().unwrap()));
    }

    #[test]
    fn ipv4_cidr_matches_ipv4_mapped_ipv6() {
        let cidr: IpCidr = "149.154.160.0/20".parse().unwrap();
        let mapped_in: IpAddr = "::ffff:149.154.167.50".parse().unwrap();
        let mapped_out: IpAddr = "::ffff:149.154.176.1".parse().unwrap();
        assert!(cidr.contains(mapped_in));
        assert!(!cidr.contains(mapped_out));
    }

    #[test]
    fn telegram_official_ranges_match_exact_boundaries() {
        let cfg = IngressConfig {
            telegram_ip_allowlist: true,
            ..IngressConfig::default()
        };
        let allowlist = IpAllowlist::from_config(&cfg).unwrap();
        assert!(allowlist.is_enabled());

        // 149.154.160.0/20 covers 149.154.160.0 ..= 149.154.175.255
        assert!(!allowlist.allows("149.154.159.255".parse().unwrap()));
        assert!(allowlist.allows("149.154.160.0".parse().unwrap()));
        assert!(allowlist.allows("149.154.167.197".parse().unwrap()));
        assert!(allowlist.allows("149.154.175.255".parse().unwrap()));
        assert!(!allowlist.allows("149.154.176.0".parse().unwrap()));

        // 91.108.4.0/22 covers 91.108.4.0 ..= 91.108.7.255
        assert!(!allowlist.allows("91.108.3.255".parse().unwrap()));
        assert!(allowlist.allows("91.108.4.0".parse().unwrap()));
        assert!(allowlist.allows("91.108.7.255".parse().unwrap()));
        assert!(!allowlist.allows("91.108.8.0".parse().unwrap()));

        // Dual-stack IPv4-mapped IPv6
        assert!(allowlist.allows("::ffff:149.154.167.50".parse().unwrap()));
        assert!(!allowlist.allows("::ffff:203.0.113.1".parse().unwrap()));
    }

    #[test]
    fn rejects_invalid_cidrs() {
        for bad in [
            "",
            "149.154.160.0",
            "149.154.160.0/",
            "149.154.160.0/33",
            "149.154.160.0/-1",
            "149.154.160.0/+20",
            "149.154.160.0/abc",
            "149.154.160.0/20/1",
            "not-an-ip/24",
            " 149.154.160.0/20",
            "149.154.160.0/20 ",
            "2001:db8::/129",
        ] {
            assert!(
                bad.parse::<IpCidr>().is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn disabled_allowlist_allows_any_ip() {
        let allowlist = IpAllowlist::from_config(&IngressConfig::default()).unwrap();
        assert!(!allowlist.is_enabled());
        assert!(allowlist.allows("203.0.113.42".parse().unwrap()));
        assert!(allowlist.allows("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn extract_client_ip_ignores_proxy_headers_when_trust_disabled() {
        let policy = IngressPolicy::from_config(&IngressConfig {
            telegram_ip_allowlist: true,
            trust_proxy_headers: false,
            ..IngressConfig::default()
        })
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("149.154.167.197"),
        );
        headers.insert("x-real-ip", HeaderValue::from_static("91.108.4.1"));
        let peer: SocketAddr = "203.0.113.9:55555".parse().unwrap();

        assert_eq!(
            policy.extract_client_ip(&headers, Some(peer)),
            Some("203.0.113.9".parse().unwrap())
        );
        assert_eq!(policy.extract_client_ip(&headers, None), None);
    }

    #[test]
    fn extract_client_ip_ignores_proxy_headers_from_untrusted_peer() {
        let policy = trusted_policy(ProxyHeader::XForwardedFor);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("149.154.167.197"),
        );
        headers.insert("x-real-ip", HeaderValue::from_static("91.108.4.1"));

        // Direct caller outside trusted_proxy_cidrs cannot spoof headers.
        let untrusted_peer: SocketAddr = "203.0.113.9:55555".parse().unwrap();
        assert_eq!(
            policy.extract_client_ip(&headers, Some(untrusted_peer)),
            Some("203.0.113.9".parse().unwrap())
        );
        assert_eq!(policy.extract_client_ip(&headers, None), None);
    }

    #[test]
    fn extract_client_ip_xff_mode_inspects_only_rightmost_xff_and_fails_closed() {
        let policy = trusted_policy(ProxyHeader::XForwardedFor);
        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();

        // Multi-hop XFF: rightmost entry wins (prevents leftmost spoofing)
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("149.154.167.197, 203.0.113.9"),
        );
        assert_eq!(
            policy.extract_client_ip(&headers, Some(peer)),
            Some("203.0.113.9".parse().unwrap())
        );

        // Multiple XFF headers: last header's rightmost entry wins
        let mut multi = HeaderMap::new();
        multi.append(
            "x-forwarded-for",
            HeaderValue::from_static("149.154.167.197"),
        );
        multi.append(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 91.108.4.5"),
        );
        assert_eq!(
            policy.extract_client_ip(&multi, Some(peer)),
            Some("91.108.4.5".parse().unwrap())
        );

        // IPv6 with and without brackets / port
        let mut v6 = HeaderMap::new();
        v6.insert(
            "x-forwarded-for",
            HeaderValue::from_static(" [2001:db8::1] "),
        );
        assert_eq!(
            policy.extract_client_ip(&v6, Some(peer)),
            Some("2001:db8::1".parse().unwrap())
        );

        let mut v6_port = HeaderMap::new();
        v6_port.insert(
            "x-forwarded-for",
            HeaderValue::from_static("[2001:db8::2]:8443"),
        );
        assert_eq!(
            policy.extract_client_ip(&v6_port, Some(peer)),
            Some("2001:db8::2".parse().unwrap())
        );

        // Malformed rightmost XFF fails closed
        let mut bad_xff = HeaderMap::new();
        bad_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("149.154.167.197, not-an-ip"),
        );
        assert_eq!(policy.extract_client_ip(&bad_xff, Some(peer)), None);

        // Blank, whitespace, commas-only, or trailing-comma XFF MUST fail closed (never fall through)
        for blank in ["", "   ", ", , ", "149.154.167.197, "] {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", HeaderValue::from_static(blank));
            h.insert("x-real-ip", HeaderValue::from_static("91.108.5.10"));
            assert_eq!(
                policy.extract_client_ip(&h, Some(peer)),
                None,
                "blank XFF `{blank}` must fail closed"
            );
        }

        // Absent XFF does NOT cross-fall back to X-Real-IP; returns peer IP
        let mut xri_only = HeaderMap::new();
        xri_only.insert("x-real-ip", HeaderValue::from_static("91.108.5.10"));
        assert_eq!(
            policy.extract_client_ip(&xri_only, Some(peer)),
            Some("127.0.0.1".parse().unwrap())
        );

        // Dual-stack IPv4-mapped trusted proxy peer matches IPv4 trusted_proxy_cidrs
        let mapped_peer: SocketAddr = "[::ffff:127.0.0.1]:44444".parse().unwrap();
        let mut ok_xff = HeaderMap::new();
        ok_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("149.154.167.197"),
        );
        assert_eq!(
            policy.extract_client_ip(&ok_xff, Some(mapped_peer)),
            Some("149.154.167.197".parse().unwrap())
        );
    }

    #[test]
    fn extract_client_ip_x_real_ip_mode_ignores_xff_and_fails_closed_on_blank() {
        let policy = trusted_policy(ProxyHeader::XRealIp);
        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();

        // Spoofed X-Forwarded-For is completely ignored; X-Real-IP wins
        let mut both = HeaderMap::new();
        both.insert(
            "x-forwarded-for",
            HeaderValue::from_static("149.154.167.197"),
        );
        both.insert("x-real-ip", HeaderValue::from_static("203.0.113.5"));
        assert_eq!(
            policy.extract_client_ip(&both, Some(peer)),
            Some("203.0.113.5".parse().unwrap())
        );

        // Valid X-Real-IP
        let mut xri = HeaderMap::new();
        xri.insert("x-real-ip", HeaderValue::from_static("91.108.5.10"));
        assert_eq!(
            policy.extract_client_ip(&xri, Some(peer)),
            Some("91.108.5.10".parse().unwrap())
        );

        // Present-but-blank or malformed X-Real-IP fails closed
        for bad in ["", "   ", "garbage"] {
            let mut h = HeaderMap::new();
            h.insert("x-real-ip", HeaderValue::from_static(bad));
            h.insert(
                "x-forwarded-for",
                HeaderValue::from_static("149.154.167.197"),
            );
            assert_eq!(
                policy.extract_client_ip(&h, Some(peer)),
                None,
                "invalid X-Real-IP `{bad}` must fail closed"
            );
        }

        // Absent X-Real-IP ignores XFF and falls back to peer
        let mut xff_only = HeaderMap::new();
        xff_only.insert(
            "x-forwarded-for",
            HeaderValue::from_static("149.154.167.197"),
        );
        assert_eq!(
            policy.extract_client_ip(&xff_only, Some(peer)),
            Some("127.0.0.1".parse().unwrap())
        );
    }

    #[test]
    fn detects_wildcard_zero_prefix_cidrs() {
        let empty = IpAllowlist::from_config(&IngressConfig::default()).unwrap();
        assert!(!empty.has_wildcard_cidr());

        let specific = IpAllowlist::from_config(&IngressConfig {
            telegram_ip_allowlist: true,
            allow_cidrs: vec!["10.0.0.0/8".to_owned(), "2001:db8::/32".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(!specific.has_wildcard_cidr());

        let v4_wildcard = IpAllowlist::from_config(&IngressConfig {
            allow_cidrs: vec!["10.0.0.0/8".to_owned(), "0.0.0.0/0".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(v4_wildcard.has_wildcard_cidr());

        let v4_non_canonical_wildcard = IpAllowlist::from_config(&IngressConfig {
            allow_cidrs: vec!["192.168.1.1/0".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(v4_non_canonical_wildcard.has_wildcard_cidr());

        let v6_wildcard = IpAllowlist::from_config(&IngressConfig {
            allow_cidrs: vec!["::/0".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(v6_wildcard.has_wildcard_cidr());

        let safe_proxy = trusted_policy(ProxyHeader::XForwardedFor);
        assert!(!safe_proxy.has_wildcard_trusted_proxy());

        let wildcard_proxy_v4 = IngressPolicy::from_config(&IngressConfig {
            telegram_ip_allowlist: true,
            trust_proxy_headers: true,
            trusted_proxy_cidrs: vec!["0.0.0.0/0".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(wildcard_proxy_v4.has_wildcard_trusted_proxy());

        let wildcard_proxy_v6 = IngressPolicy::from_config(&IngressConfig {
            telegram_ip_allowlist: true,
            trust_proxy_headers: true,
            trusted_proxy_cidrs: vec!["127.0.0.1/32".to_owned(), "::/0".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(wildcard_proxy_v6.has_wildcard_trusted_proxy());
    }

    #[test]
    fn policy_detects_wildcard_allow_cidrs() {
        let empty = IngressPolicy::from_config(&IngressConfig::default()).unwrap();
        assert!(!empty.has_wildcard_allow_cidr());

        let telegram_only = IngressPolicy::from_config(&IngressConfig {
            telegram_ip_allowlist: true,
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(!telegram_only.has_wildcard_allow_cidr());

        let specific = IngressPolicy::from_config(&IngressConfig {
            telegram_ip_allowlist: true,
            allow_cidrs: vec!["10.0.0.0/8".to_owned(), "2001:db8::/32".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(!specific.has_wildcard_allow_cidr());

        let v4_wildcard = IngressPolicy::from_config(&IngressConfig {
            allow_cidrs: vec!["0.0.0.0/0".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(v4_wildcard.has_wildcard_allow_cidr());

        let v6_wildcard = IngressPolicy::from_config(&IngressConfig {
            allow_cidrs: vec!["::/0".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(v6_wildcard.has_wildcard_allow_cidr());

        let mixed = IngressPolicy::from_config(&IngressConfig {
            telegram_ip_allowlist: true,
            allow_cidrs: vec!["10.0.0.0/8".to_owned(), "::/0".to_owned()],
            ..IngressConfig::default()
        })
        .unwrap();
        assert!(mixed.has_wildcard_allow_cidr());
    }
}
