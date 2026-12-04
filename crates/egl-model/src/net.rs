//! Network value types with Bash-exact parse rules (D3).
//!
//! Every rule here mirrors a frozen `egresslock` Bash predicate so the
//! Rust engine inherits its security parity by construction:
//! - [`StrictIpv4`] — `cfg_is_ipv4` (`egresslock:3848-3858`): decimal
//!   octets `0..=255`, **no leading zeros** (`010.0.0.1` is rejected —
//!   Bash arithmetic would read it as octal; `"0"` stays valid).
//! - [`ProfileSubnet`] — `cidr_parse` (`egresslock:1235-1260`): prefix
//!   `8..=29`, canonical network address required (host bits set is a
//!   config error, never a silent re-render), bridge gateway =
//!   first usable, anchor = last usable.
//! - [`AddressRange`] — `cidr_parse_any` (`egresslock:1268-1291`): the
//!   relaxed parser for FOREIGN networks in the overlap scan: any
//!   prefix `0..=32`, canonical or not, yielding the occupied range.
//! - [`Port`] — `cfg_is_port` (`egresslock:3827-3837`): ASCII digits
//!   only, leading zeros stripped (`:0443` stays accepted and
//!   canonicalizes to `443` so nftables never sees octal), digit
//!   count bounded BEFORE any arithmetic (a 20-digit token cannot wrap
//!   into range), value `1..=65535`.
//! - [`MacAddr`] / [`gw_mac`] — `gw_mac` (`egresslock:992-996`): the
//!   kit's pinned gateway MAC is `02:` + the first five SHA-256 digest
//!   bytes of `"<profile>|<gw_ip>"` in lowercase colon-hex.

use std::fmt;
use std::str::FromStr;

use crate::policy::ProfileName;
use crate::sha256;

/// Decimal `A.B.C.D` with no leading zeros (`cfg_is_ipv4` parity).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct StrictIpv4 {
    bits: u32,
}

impl StrictIpv4 {
    /// Wrap a host-order u32 (octet `A` is the high byte).
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self { bits }
    }

    /// The host-order u32 value.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.bits
    }

    /// The dotted-decimal spelling.
    #[must_use]
    pub fn to_dotted(self) -> String {
        format!(
            "{}.{}.{}.{}",
            (self.bits >> 24) & 0xff,
            (self.bits >> 16) & 0xff,
            (self.bits >> 8) & 0xff,
            self.bits & 0xff
        )
    }
}

impl fmt::Display for StrictIpv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_dotted())
    }
}

/// Parse failure for [`StrictIpv4`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ipv4Error {
    /// Not four 1-3 digit decimal octets in `0..=255`, or a leading
    /// zero like `010` (the octal trap).
    Syntax,
}

impl fmt::Display for Ipv4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "invalid IPv4 address (expected four decimal octets 0-255 with no leading zeros)",
        )
    }
}

impl std::error::Error for Ipv4Error {}

impl FromStr for StrictIpv4 {
    type Err = Ipv4Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 4 {
            return Err(Ipv4Error::Syntax);
        }
        let mut bits = 0u32;
        for (i, part) in parts.iter().enumerate() {
            let octet = parse_octet(part).ok_or(Ipv4Error::Syntax)?;
            bits |= (octet as u32) << (24 - 8 * i);
        }
        Ok(Self { bits })
    }
}

/// One strict IPv4 octet: 1-3 ASCII digits, no leading zero, `<= 255`.
fn parse_octet(part: &str) -> Option<u8> {
    let bytes = part.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 {
        return None;
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // Leading zeros are rejected: `010` would read as octal 8 in the
    // Bash arithmetic this replaces (R-011-1 finding 3).
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    let value: u32 = part.parse().ok()?;
    u8::try_from(value).ok()
}

/// A profile's subnet: strict CIDR with prefix `8..=29` and a
/// canonical network address (`cidr_parse` parity).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProfileSubnet {
    network_bits: u32,
    prefix_len: u8,
}

impl ProfileSubnet {
    /// The canonical network address (host bits are zero by
    /// construction).
    #[must_use]
    pub const fn network(self) -> StrictIpv4 {
        StrictIpv4::from_bits(self.network_bits)
    }

    /// The prefix length, always in `8..=29`.
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// The broadcast address (all host bits set).
    #[must_use]
    pub const fn broadcast(self) -> StrictIpv4 {
        StrictIpv4::from_bits(self.network_bits | host_mask(self.prefix_len))
    }

    /// First usable address — the bridge gateway (DNS allow target).
    #[must_use]
    pub const fn bridge_gateway(self) -> StrictIpv4 {
        StrictIpv4::from_bits(self.network_bits + 1)
    }

    /// Last usable address — the anchor address.
    #[must_use]
    pub const fn anchor_ip(self) -> StrictIpv4 {
        StrictIpv4::from_bits(self.network_bits | (host_mask(self.prefix_len) - 1))
    }

    /// True if `ip` lies inside the usable range (bridge gateway ..
    /// anchor). The conf loader's gateway-membership check uses this.
    #[must_use]
    pub fn contains_usable_gateway(self, ip: StrictIpv4) -> bool {
        let first = self.network_bits + 1;
        let last = self.network_bits | (host_mask(self.prefix_len) - 1);
        ip.bits() >= first && ip.bits() <= last
    }

    /// The occupied address range (network .. broadcast).
    #[must_use]
    pub const fn occupied_range(self) -> AddressRange {
        AddressRange {
            first: self.network_bits,
            last: self.network_bits | host_mask(self.prefix_len),
        }
    }
}

/// All host bits set for a prefix length in `0..=32`.
const fn host_mask(prefix_len: u8) -> u32 {
    if prefix_len >= 32 {
        // /32 occupies exactly one address; shifting by 32 would trap.
        0
    } else if prefix_len == 0 {
        0xffff_ffff
    } else {
        u32::MAX >> prefix_len
    }
}

impl fmt::Display for ProfileSubnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix_len)
    }
}

/// Parse failure for [`ProfileSubnet`], keeping `cidr_parse`'s three
/// return classes distinct.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SubnetError {
    /// Malformed CIDR or non-strict IPv4 address (`rc 1`).
    Syntax,
    /// Prefix length outside `8..=29` (`rc 2`) — including the
    /// leading-zero spellings like `/08` that Bash arithmetic rejects.
    PrefixRange,
    /// Host bits set in a profile subnet (`rc 3`) — never a silent
    /// re-render (fail closed, ARC-11-D3).
    HostBitsSet,
}

impl fmt::Display for SubnetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax => f.write_str(
                "invalid subnet (expected A.B.C.D/P with strict IPv4 address notation)",
            ),
            Self::PrefixRange => {
                f.write_str("subnet prefix length must be between 8 and 29")
            }
            Self::HostBitsSet => f.write_str(
                "subnet is not a canonical network address (host bits are set); write the network address, e.g. 10.10.0.0/24 not 10.10.0.1/24",
            ),
        }
    }
}

impl std::error::Error for SubnetError {}

impl FromStr for ProfileSubnet {
    type Err = SubnetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, plen) = split_cidr(s).ok_or(SubnetError::Syntax)?;
        let addr = StrictIpv4::from_str(addr).map_err(|_| SubnetError::Syntax)?;
        let plen = match classify_prefix(plen) {
            // Leading-zero spellings (`/08`) mirror the Bash octal
            // arithmetic error: a prefix-range failure.
            Some(PlenToken::LeadingZero) => return Err(SubnetError::PrefixRange),
            Some(PlenToken::Value(n)) => n,
            None => return Err(SubnetError::Syntax),
        };
        if !(8..=29).contains(&plen) {
            return Err(SubnetError::PrefixRange);
        }
        let mask = !host_mask(plen);
        let net = addr.bits() & mask;
        if net != addr.bits() {
            return Err(SubnetError::HostBitsSet);
        }
        Ok(Self {
            network_bits: net,
            prefix_len: plen,
        })
    }
}

/// Split `A.B.C.D/P` and validate the *shape* only: address token and
/// a 1-2 digit prefix token (the Bash regex `^([0-9]{1,3}\.…)/([0-9]{1,2})$`).
fn split_cidr(s: &str) -> Option<(&str, &str)> {
    let (addr, plen) = s.split_once('/')?;
    let plen_bytes = plen.as_bytes();
    if plen_bytes.is_empty() || plen_bytes.len() > 2 {
        return None;
    }
    if !plen_bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some((addr, plen))
}

/// A shape-valid prefix token. A leading zero (`08`, `00`) is kept
/// distinct: Bash arithmetic rejects it as an octal error, which the
/// strict parser classifies as a prefix-range failure and the relaxed
/// foreign parser as a syntax failure.
enum PlenToken {
    Value(u8),
    LeadingZero,
}

fn classify_prefix(plen: &str) -> Option<PlenToken> {
    let bytes = plen.as_bytes();
    if bytes.len() > 1 && bytes[0] == b'0' {
        return Some(PlenToken::LeadingZero);
    }
    plen.parse().ok().map(PlenToken::Value)
}

/// The occupied address range of any CIDR, `0..=32`, canonical or not
/// (`cidr_parse_any` parity — the relaxed parser for FOREIGN networks
/// in the overlap scan; configured profiles keep [`ProfileSubnet`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AddressRange {
    first: u32,
    last: u32,
}

impl AddressRange {
    /// Wrap raw host-order bounds (`A` is the high byte of `first`).
    ///
    /// The overlap scan's target operand (EGL-681 D1): the profile's
    /// USABLE range `bridge_gateway()..=anchor_ip()` (`egresslock:1688`
    /// `CIDR_FIRST..=CIDR_LAST`), built from the strict types' own
    /// accessors — callers never hand-compute mask arithmetic here.
    #[must_use]
    pub const fn from_bits(first: u32, last: u32) -> Self {
        Self { first, last }
    }

    /// First occupied address (the masked network, even when the input
    /// was non-canonical).
    #[must_use]
    pub const fn first(self) -> StrictIpv4 {
        StrictIpv4::from_bits(self.first)
    }

    /// Last occupied address (broadcast).
    #[must_use]
    pub const fn last(self) -> StrictIpv4 {
        StrictIpv4::from_bits(self.last)
    }

    /// True if two ranges share any address space (`cidr_overlaps`
    /// parity: `first1 <= last2 && first2 <= last1`).
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.first <= other.last && other.first <= self.last
    }
}

/// Parse failure for [`AddressRange`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddressRangeError {
    /// Malformed CIDR, non-strict IPv4, prefix outside `0..=32`, or a
    /// leading-zero prefix spelling.
    Syntax,
}

impl fmt::Display for AddressRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid network range (expected A.B.C.D/P with prefix 0-32)")
    }
}

impl std::error::Error for AddressRangeError {}

impl FromStr for AddressRange {
    type Err = AddressRangeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, plen) = split_cidr(s).ok_or(AddressRangeError::Syntax)?;
        let addr = StrictIpv4::from_str(addr).map_err(|_| AddressRangeError::Syntax)?;
        let plen = match classify_prefix(plen) {
            // The relaxed foreign parser folds the octal-error class
            // into plain syntax failure (Bash `cidr_parse_any` rc 1).
            Some(PlenToken::LeadingZero) | None => return Err(AddressRangeError::Syntax),
            Some(PlenToken::Value(n)) => n,
        };
        if plen > 32 {
            return Err(AddressRangeError::Syntax);
        }
        let mask = !host_mask(plen);
        let net = addr.bits() & mask;
        Ok(Self {
            first: net,
            last: net | host_mask(plen),
        })
    }
}

/// A TCP/UDP port in `1..=65535`, canonical decimal (`cfg_is_port` +
/// `cfg_port_canon` parity).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Port(std::num::NonZeroU16);

impl Port {
    /// The canonical decimal value.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0.get()
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.get())
    }
}

/// Parse failure for [`Port`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortError {
    /// Not ASCII digits only (`443x`, empty).
    Syntax,
    /// Zero, or a value outside `1..=65535` — including tokens whose
    /// digit count exceeds 5 after zero-stripping, so a 20-digit token
    /// can never wrap into range (R-EGL-310-6 F3).
    Range,
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax => f.write_str("invalid port (expected decimal digits only)"),
            Self::Range => f.write_str("port is outside 1-65535"),
        }
    }
}

impl std::error::Error for PortError {}

impl FromStr for Port {
    type Err = PortError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(PortError::Syntax);
        }
        // Strip leading zeros first so the established `:0443`
        // spelling stays accepted (EGL-365)…
        let stripped = s.trim_start_matches('0');
        // …then bound the digit count BEFORE any arithmetic, and
        // normalize to canonical decimal so nftables never sees an
        // octal-looking dport.
        if stripped.is_empty() || stripped.len() > 5 {
            return Err(PortError::Range);
        }
        let value: u32 = stripped.parse().map_err(|_| PortError::Range)?;
        if !(1..=65535).contains(&value) {
            return Err(PortError::Range);
        }
        Ok(Self(
            std::num::NonZeroU16::new(value as u16).expect("value is 1..=65535"),
        ))
    }
}

impl TryFrom<u16> for Port {
    type Error = PortError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        if value == 0 {
            return Err(PortError::Range);
        }
        Ok(Self(
            std::num::NonZeroU16::new(value).expect("value is nonzero"),
        ))
    }
}

/// A 48-bit MAC address, lowercase colon-hex when displayed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    /// Wrap six raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

/// The kit's pinned gateway MAC (EGL-123-D3): `02:` (locally
/// administered, unicast) followed by the first five bytes of
/// `SHA-256("<profile>|<gw_ip>")`. Hermetic — derived from conf
/// identity, never configured, so the nft exemption compiles without a
/// running container (EGL-91: policy before gateway start).
#[must_use]
pub fn gw_mac(profile: &ProfileName, gateway_ip: StrictIpv4) -> MacAddr {
    let material = format!("{}|{}", profile.as_str(), gateway_ip.to_dotted());
    let digest = sha256::sha256(material.as_bytes());
    MacAddr::from_bytes([0x02, digest[0], digest[1], digest[2], digest[3], digest[4]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_ipv4_accepts_valid_and_rejects_leading_zeros() {
        for ok in [
            "10.0.0.1",
            "0.0.0.0",
            "198.51.100.254",
            "255.255.255.255",
            "0.1.2.3",
        ] {
            assert!(StrictIpv4::from_str(ok).is_ok(), "should accept {ok}");
        }
        for bad in [
            "010.0.0.1", // leading-zero octet (octal trap)
            "0.0.0.00",
            "1.2.3",
            "1.2.3.4.5",
            "256.1.1.1",
            "1.2.3.256",
            "1.2.3.",
            ".1.2.3",
            "1..2.3",
            "a.b.c.d",
            "1.2.3.-4",
            "",
            "1234.1.1.1",
        ] {
            assert!(StrictIpv4::from_str(bad).is_err(), "should reject {bad:?}");
        }
        assert_eq!(
            StrictIpv4::from_str("1.2.3.4").unwrap().to_dotted(),
            "1.2.3.4"
        );
    }

    #[test]
    fn profile_subnet_range_and_usable_math() {
        let s = ProfileSubnet::from_str("10.10.0.0/24").unwrap();
        assert_eq!(s.network().to_dotted(), "10.10.0.0");
        assert_eq!(s.broadcast().to_dotted(), "10.10.0.255");
        assert_eq!(s.bridge_gateway().to_dotted(), "10.10.0.1");
        assert_eq!(s.anchor_ip().to_dotted(), "10.10.0.254");
        assert_eq!(s.prefix_len(), 24);
        assert!(s.contains_usable_gateway(StrictIpv4::from_str("10.10.0.1").unwrap()));
        assert!(s.contains_usable_gateway(StrictIpv4::from_str("10.10.0.254").unwrap()));
        assert!(!s.contains_usable_gateway(StrictIpv4::from_str("10.10.0.255").unwrap()));
        assert!(!s.contains_usable_gateway(StrictIpv4::from_str("10.10.1.1").unwrap()));

        // Smallest and largest legal prefixes.
        assert!(ProfileSubnet::from_str("10.0.0.0/8").is_ok());
        assert!(ProfileSubnet::from_str("10.0.0.0/29").is_ok());
        // /29 usable math: first = net+1, last = bcast-1.
        let s29 = ProfileSubnet::from_str("10.0.0.0/29").unwrap();
        assert_eq!(s29.bridge_gateway().to_dotted(), "10.0.0.1");
        assert_eq!(s29.anchor_ip().to_dotted(), "10.0.0.6");
    }

    #[test]
    fn profile_subnet_rejects_prefix_and_host_bits() {
        // Prefix range: 7 and 30 are outside 8..=29.
        assert_eq!(
            ProfileSubnet::from_str("10.0.0.0/7").unwrap_err(),
            SubnetError::PrefixRange
        );
        assert_eq!(
            ProfileSubnet::from_str("10.0.0.0/30").unwrap_err(),
            SubnetError::PrefixRange
        );
        // Leading-zero prefix spelling mirrors the Bash octal error.
        assert_eq!(
            ProfileSubnet::from_str("10.0.0.0/08").unwrap_err(),
            SubnetError::PrefixRange
        );
        // Host bits set is a config error, not a silent re-render.
        assert_eq!(
            ProfileSubnet::from_str("10.10.0.1/24").unwrap_err(),
            SubnetError::HostBitsSet
        );
        // Syntax class.
        for bad in [
            "10.10.0.0",
            "10.10.0.0/",
            "/24",
            "10.10.0.0/abc",
            "10.10.0.0/100",
            "010.10.0.0/24",
            "10.10.0.0 /24",
            "",
        ] {
            assert_eq!(
                ProfileSubnet::from_str(bad).unwrap_err(),
                SubnetError::Syntax,
                "should be Syntax for {bad:?}"
            );
        }
    }

    #[test]
    fn address_range_relaxed_parse_and_overlap() {
        // Foreign overlap checks accept 0..=32, canonical or not.
        let a = AddressRange::from_str("10.0.0.0/8").unwrap();
        assert_eq!(a.first().to_dotted(), "10.0.0.0");
        assert_eq!(a.last().to_dotted(), "10.255.255.255");
        let b = AddressRange::from_str("10.1.0.0/16").unwrap();
        let c = AddressRange::from_str("198.51.100.0/24").unwrap();
        assert!(a.overlaps(b));
        assert!(!a.overlaps(c));
        // Non-canonical foreign input is masked, never rejected.
        let n = AddressRange::from_str("10.99.7.9/8").unwrap();
        assert_eq!(n.first().to_dotted(), "10.0.0.0");
        assert!(a.overlaps(n));
        // Prefix 0 covers everything; prefix 32 is one address.
        let all = AddressRange::from_str("1.2.3.4/0").unwrap();
        assert_eq!(all.first().to_dotted(), "0.0.0.0");
        assert_eq!(all.last().to_dotted(), "255.255.255.255");
        assert!(all.overlaps(c));
        let one = AddressRange::from_str("198.51.100.9/32").unwrap();
        assert_eq!(one.first().to_dotted(), "198.51.100.9");
        assert_eq!(one.last().to_dotted(), "198.51.100.9");
        assert!(c.overlaps(one));
        // Occupied range of a profile subnet agrees with the strict type.
        let s = ProfileSubnet::from_str("10.10.0.0/24").unwrap();
        assert_eq!(
            s.occupied_range(),
            AddressRange::from_str("10.10.0.0/24").unwrap()
        );
        // from_bits rebuilds the usable range the overlap scan targets
        // (bridge gateway .. anchor, EGL-681 D1).
        let usable = AddressRange::from_bits(s.bridge_gateway().bits(), s.anchor_ip().bits());
        assert_eq!(usable.first().to_dotted(), "10.10.0.1");
        assert_eq!(usable.last().to_dotted(), "10.10.0.254");
        assert!(usable.overlaps(AddressRange::from_str("10.10.0.200/32").unwrap()));
        assert!(!usable.overlaps(AddressRange::from_str("10.10.1.0/24").unwrap()));
        // Out-of-range / malformed.
        for bad in [
            "10.0.0.0/33",
            "10.0.0.0/08",
            "10.0.0.0/-1",
            "10.0.0.0",
            "300.0.0.0/8",
        ] {
            assert!(
                AddressRange::from_str(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn port_normalizes_leading_zeros_and_bounds_digits() {
        // `:0443` stays accepted and canonicalizes to 443.
        assert_eq!(Port::from_str("0443").unwrap().value(), 443);
        assert_eq!(Port::from_str("0443").unwrap().to_string(), "443");
        assert_eq!(Port::from_str("443").unwrap().value(), 443);
        assert_eq!(Port::from_str("1").unwrap().value(), 1);
        assert_eq!(Port::from_str("65535").unwrap().value(), 65535);
        // Zero in every spelling.
        assert_eq!(Port::from_str("0").unwrap_err(), PortError::Range);
        assert_eq!(Port::from_str("00000").unwrap_err(), PortError::Range);
        // Out of range.
        assert_eq!(Port::from_str("65536").unwrap_err(), PortError::Range);
        assert_eq!(Port::from_str("99999").unwrap_err(), PortError::Range);
        // 20-digit token: digit count bounded before arithmetic, so no
        // u64 wrap can smuggle it into range (R-EGL-310-6 F3).
        assert_eq!(
            Port::from_str("18446744073709551617").unwrap_err(),
            PortError::Range
        );
        // Non-digits.
        for bad in ["443x", "", " 443", "44 ", "-443", "44;3"] {
            assert_eq!(
                Port::from_str(bad).unwrap_err(),
                PortError::Syntax,
                "should be Syntax for {bad:?}"
            );
        }
        // TryFrom keeps 0 out.
        assert!(Port::try_from(0u16).is_err());
        assert_eq!(Port::try_from(80u16).unwrap().value(), 80);
    }

    #[test]
    fn gw_mac_matches_sha256sum_parity() {
        // printf '%s' "main|10.10.0.1" | sha256sum -> 9051f375806ae0de…
        // MAC = 02: + first five digest bytes.
        let mac = gw_mac(
            &ProfileName::from_str("main").unwrap(),
            StrictIpv4::from_str("10.10.0.1").unwrap(),
        );
        assert_eq!(mac.to_string(), "02:90:51:f3:75:80");
        // printf '%s' "ci-runner|10.20.0.1" | sha256sum -> 9706ec99c09256…
        let mac2 = gw_mac(
            &ProfileName::from_str("ci-runner").unwrap(),
            StrictIpv4::from_str("10.20.0.1").unwrap(),
        );
        assert_eq!(mac2.to_string(), "02:97:06:ec:99:c0");
        // Same profile+IP is deterministic (hermetic).
        assert_eq!(
            mac,
            gw_mac(
                &ProfileName::from_str("main").unwrap(),
                StrictIpv4::from_str("10.10.0.1").unwrap()
            )
        );
    }
}
