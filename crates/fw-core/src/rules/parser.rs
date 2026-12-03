use crate::error::{FwError, Result};
use crate::rules::{AddressMatcher, ParsedEndpoint, PortRange};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Parses a semicolon-separated rule expression (simplewall-compatible syntax):
/// - `192.168.0.1`
/// - `192.168.0.1:443`
/// - `192.168.0.0/24`
/// - `192.168.0.1-192.168.0.255`
/// - `192.168.0.1-192.168.0.255:80`
/// - `fe80::/10`, `[fc00::1]:443`, `::1`
/// - `443`, `8000-8080`
pub fn parse_rule_endpoints(input: &str) -> Result<Vec<ParsedEndpoint>> {
    let mut out = Vec::new();
    for raw in input.split(';') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        out.push(parse_single_endpoint(token)?);
    }
    Ok(out)
}

fn parse_single_endpoint(token: &str) -> Result<ParsedEndpoint> {
    // 1. Pure port or port range: "443" or "8000-8080"
    if token.chars().all(|c| c.is_ascii_digit() || c == '-') && !token.contains('.') {
        let pr = parse_port_range(token)?;
        return Ok(ParsedEndpoint {
            addr: None,
            port: Some(pr),
        });
    }

    // 2. Bracketed IPv6 with optional port: "[fc00::1]:443" or "[fc00::1]"
    if let Some(rest) = token.strip_prefix('[') {
        let (ip_part, after) = rest.split_once(']').ok_or_else(|| FwError::RuleParse {
            expr: token.to_string(),
            reason: "unclosed '[' in IPv6 address".into(),
        })?;
        let port = if let Some(p) = after.strip_prefix(':') {
            Some(parse_port_range(p)?)
        } else if after.is_empty() {
            None
        } else {
            return Err(FwError::RuleParse {
                expr: token.to_string(),
                reason: format!("unexpected trailing characters '{after}'"),
            });
        };
        let addr = parse_v6_addr(ip_part, token)?;
        return Ok(ParsedEndpoint {
            addr: Some(addr),
            port,
        });
    }

    // 3. Unbracketed IPv6 (contains at least two ':')
    if token.matches(':').count() >= 2 {
        let addr = parse_v6_addr(token, token)?;
        return Ok(ParsedEndpoint {
            addr: Some(addr),
            port: None,
        });
    }

    // 4. IPv4 (single, CIDR, or range) with optional ":port" or ":port-port"
    let (addr_part, port) = if let Some((a, p)) = token.rsplit_once(':') {
        (a, Some(parse_port_range(p)?))
    } else {
        (token, None)
    };

    let addr = parse_v4_addr(addr_part, token)?;
    Ok(ParsedEndpoint {
        addr: Some(addr),
        port,
    })
}

fn parse_port_range(s: &str) -> Result<PortRange> {
    if let Some((a, b)) = s.split_once('-') {
        let low: u16 = a.trim().parse().map_err(|_| FwError::RuleParse {
            expr: s.to_string(),
            reason: "invalid start port".into(),
        })?;
        let high: u16 = b.trim().parse().map_err(|_| FwError::RuleParse {
            expr: s.to_string(),
            reason: "invalid end port".into(),
        })?;
        if low > high {
            return Err(FwError::RuleParse {
                expr: s.to_string(),
                reason: "start port > end port".into(),
            });
        }
        Ok(PortRange { low, high })
    } else {
        let p: u16 = s.trim().parse().map_err(|_| FwError::RuleParse {
            expr: s.to_string(),
            reason: "invalid port".into(),
        })?;
        Ok(PortRange { low: p, high: p })
    }
}

fn parse_v4_addr(s: &str, full: &str) -> Result<AddressMatcher> {
    if let Some((ip_s, prefix_s)) = s.split_once('/') {
        let addr: Ipv4Addr = ip_s.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv4 address".into(),
        })?;
        let prefix: u32 = prefix_s.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv4 CIDR prefix".into(),
        })?;
        if prefix > 32 {
            return Err(FwError::RuleParse {
                expr: full.to_string(),
                reason: "IPv4 CIDR prefix must be 0..=32".into(),
            });
        }
        // Host bits are cleared, so the address and the mask describe the same network
        // whichever operand WFP masks on its side.
        let mask_bits = if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        };
        let mask = Ipv4Addr::from(mask_bits);
        Ok(AddressMatcher::V4Mask {
            addr: addr & mask,
            mask,
        })
    } else if let Some((a, b)) = s.split_once('-') {
        let low: Ipv4Addr = a.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv4 range start".into(),
        })?;
        let high: Ipv4Addr = b.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv4 range end".into(),
        })?;
        if u32::from(low) > u32::from(high) {
            return Err(FwError::RuleParse {
                expr: full.to_string(),
                reason: "IPv4 range start > end".into(),
            });
        }
        Ok(AddressMatcher::V4Range { low, high })
    } else {
        let addr: Ipv4Addr = s.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv4 address".into(),
        })?;
        Ok(AddressMatcher::V4Mask {
            addr,
            mask: Ipv4Addr::BROADCAST,
        })
    }
}

fn parse_v6_addr(s: &str, full: &str) -> Result<AddressMatcher> {
    if let Some((ip_s, prefix_s)) = s.split_once('/') {
        let addr: Ipv6Addr = ip_s.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv6 address".into(),
        })?;
        let prefix_len: u8 = prefix_s.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv6 prefix".into(),
        })?;
        if prefix_len > 128 {
            return Err(FwError::RuleParse {
                expr: full.to_string(),
                reason: "IPv6 prefix must be 0..=128".into(),
            });
        }
        Ok(AddressMatcher::V6Prefix {
            addr: mask_v6(addr, prefix_len),
            prefix_len,
        })
    } else if let Some((a, b)) = s.split_once('-') {
        let low: Ipv6Addr = a.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv6 range start".into(),
        })?;
        let high: Ipv6Addr = b.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv6 range end".into(),
        })?;
        if u128::from(low) > u128::from(high) {
            return Err(FwError::RuleParse {
                expr: full.to_string(),
                reason: "IPv6 range start > end".into(),
            });
        }
        Ok(AddressMatcher::V6Range { low, high })
    } else {
        let addr: Ipv6Addr = s.trim().parse().map_err(|_| FwError::RuleParse {
            expr: full.to_string(),
            reason: "invalid IPv6 address".into(),
        })?;
        Ok(AddressMatcher::V6Prefix {
            addr,
            prefix_len: 128,
        })
    }
}

/// Same as for IPv4: the address is reduced to its `prefix_len` first bits.
fn mask_v6(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let mask = if prefix_len == 0 {
        0u128
    } else {
        u128::MAX << (128 - prefix_len)
    };
    Ipv6Addr::from(u128::from(addr) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single(expr: &str) -> AddressMatcher {
        let endpoints = parse_rule_endpoints(expr).unwrap();
        assert_eq!(endpoints.len(), 1, "{expr}");
        endpoints[0].addr.clone().unwrap()
    }

    #[test]
    fn test_cidr_host_bits_are_cleared() {
        assert_eq!(
            single("192.168.1.5/24"),
            AddressMatcher::V4Mask {
                addr: Ipv4Addr::new(192, 168, 1, 0),
                mask: Ipv4Addr::new(255, 255, 255, 0),
            }
        );
        assert_eq!(
            single("fe80::1234:5678/10"),
            AddressMatcher::V6Prefix {
                addr: "fe80::".parse().unwrap(),
                prefix_len: 10,
            }
        );
        assert_eq!(
            single("10.1.2.3/0"),
            AddressMatcher::V4Mask {
                addr: Ipv4Addr::UNSPECIFIED,
                mask: Ipv4Addr::UNSPECIFIED,
            }
        );
        assert_eq!(
            single("::1/0"),
            AddressMatcher::V6Prefix {
                addr: Ipv6Addr::UNSPECIFIED,
                prefix_len: 0,
            }
        );
    }

    #[test]
    fn test_parse_ports_and_ranges() {
        let eps = parse_rule_endpoints("80; 443; 8000-8080").unwrap();
        assert_eq!(eps.len(), 3);
        assert_eq!(eps[0].port, Some(PortRange { low: 80, high: 80 }));
        assert_eq!(
            eps[2].port,
            Some(PortRange {
                low: 8000,
                high: 8080
            })
        );
    }

    #[test]
    fn test_parse_ipv4_variants() {
        let eps = parse_rule_endpoints(
            "192.168.1.1; 192.168.1.0/24; 10.0.0.1-10.0.0.255:443; 8.8.8.8:53",
        )
        .unwrap();
        assert_eq!(eps.len(), 4);
        assert_eq!(
            eps[1].addr,
            Some(AddressMatcher::V4Mask {
                addr: Ipv4Addr::new(192, 168, 1, 0),
                mask: Ipv4Addr::new(255, 255, 255, 0),
            })
        );
        assert_eq!(
            eps[2].addr,
            Some(AddressMatcher::V4Range {
                low: Ipv4Addr::new(10, 0, 0, 1),
                high: Ipv4Addr::new(10, 0, 0, 255),
            })
        );
        assert_eq!(
            eps[2].port,
            Some(PortRange {
                low: 443,
                high: 443
            })
        );
        assert_eq!(eps[3].port, Some(PortRange { low: 53, high: 53 }));
    }

    #[test]
    fn test_parse_ipv6_variants() {
        let eps = parse_rule_endpoints("::1; fe80::/10; [fc00::1]:443").unwrap();
        assert_eq!(eps.len(), 3);
        assert_eq!(
            eps[1].addr,
            Some(AddressMatcher::V6Prefix {
                addr: "fe80::".parse().unwrap(),
                prefix_len: 10,
            })
        );
        assert_eq!(
            eps[2].port,
            Some(PortRange {
                low: 443,
                high: 443
            })
        );
    }

    #[test]
    fn test_invalid_inputs() {
        assert!(parse_rule_endpoints("999.0.0.1").is_err());
        assert!(parse_rule_endpoints("192.168.1.0/33").is_err());
        assert!(parse_rule_endpoints("8080-80").is_err());
    }
}
