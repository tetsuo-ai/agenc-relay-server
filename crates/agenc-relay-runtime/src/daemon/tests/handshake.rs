//! A whole TLS handshake in memory.
#![forbid(unsafe_code)]

use agenc_relay_transport::TlsIdentity;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, Connection, ServerConfig, ServerConnection};

use super::TestResult;
use crate::sync::Arc;

/// Lets this client connect to this server. Both have to agree.
pub(super) fn handshake(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> Result<(), rustls::Error> {
    let name = ServerName::try_from("relay.example").expect("a name");
    let mut client = Connection::from(ClientConnection::new(Arc::clone(client), name)?);
    let mut server = Connection::from(ServerConnection::new(Arc::clone(server))?);
    while client.wants_write() || server.wants_write() {
        carry(&mut client, &mut server)?;
        carry(&mut server, &mut client)?;
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    Ok(())
}

fn carry(from: &mut Connection, to: &mut Connection) -> Result<(), rustls::Error> {
    while from.wants_write() {
        let mut records = Vec::new();
        from.write_tls(&mut records).expect("written to memory");
        let mut unread = records.as_slice();
        while !unread.is_empty() {
            to.read_tls(&mut unread).expect("read from memory");
            to.process_new_packets()?;
        }
    }
    Ok(())
}

pub(super) fn identity(seed: u8) -> TestResult<TlsIdentity> {
    Ok(TlsIdentity::self_signed(&[seed; 32])?)
}

/// What the others have to know of the identity with this seed.
pub(super) fn pin(seed: u8) -> TestResult<[u8; 32]> {
    Ok(*identity(seed)?.key_sha256())
}
