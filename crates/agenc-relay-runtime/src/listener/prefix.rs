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

    #[test]
    fn an_ipv4_address_has_the_same_key_in_both_ways_to_write_it() {
        let address = Ipv4Addr::new(203, 0, 113, 9);
        let key = SourceAddressKey::ipv4(address.octets());
        assert!(source_key(SocketAddr::from((address, 6697))) == key);
        let mapped = address.to_ipv6_mapped();
        assert!(source_key(SocketAddr::from((mapped, 6697))) == key);

        let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 5);
        let key = SourceAddressKey::ipv6(address.octets());
        assert!(source_key(SocketAddr::from((address, 6697))) == key);
    }
}
