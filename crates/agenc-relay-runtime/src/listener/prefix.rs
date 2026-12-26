//! What the relay keeps of the address of a client. Nothing but the listener ever sees the address
//! itself, so it cannot get into the database, the log or an answer.

use std::net::{IpAddr, SocketAddr};

use crate::state_core::inbox::SourceAddressKey;

/// Makes the key of an address. An IPv4 address that a socket for both families shows as an IPv6
/// address has the same key as elsewhere.
#[must_use]
pub fn source_key(peer: SocketAddr) -> SourceAddressKey {
    match peer.ip() {
        IpAddr::V4(address) => SourceAddressKey::ipv4(address.octets()),
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => SourceAddressKey::ipv4(mapped.octets()),
            None => SourceAddressKey::ipv6(address.octets()),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::state_core::inbox::AddressFamily;

    #[test]
    fn keys_follow_the_family_and_collapse_mapped_addresses() {
        let v4 = source_key(SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 6697)));
        assert_eq!(v4.family(), AddressFamily::Ipv4);
        let mapped = source_key(SocketAddr::from((
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xcb00, 0x7109),
            6697,
        )));
        assert!(mapped == v4, "mapped addresses key as their IPv4 host");
        let v6 = source_key(SocketAddr::from((
            Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 5),
            6697,
        )));
        assert_eq!(v6.family(), AddressFamily::Ipv6);
        assert!(v6 != v4);
    }
}
