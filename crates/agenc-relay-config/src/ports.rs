//! Whether the operating system lets the relay open the ports of its listeners.

use crate::config::Config;
use crate::error::{ConfigError, ConfigReport, IssueSink, SchemaKey, ValidationStage};
use crate::host::{HostReader, HostSource, status_mask};
use crate::listeners::ListenerBind;
use crate::paths::index_u16;

/// The first port that every process may open, if the system does not name another one.
const FIRST_FREE_PORT: u16 = 1_024;
/// The bit of the capability `CAP_NET_BIND_SERVICE` (Linux `capability.h`).
const CAP_NET_BIND_SERVICE: u32 = 10;

const PORT_RULE: &str = "the system does not let this process open the port; that needs the \
     capability CAP_NET_BIND_SERVICE, which the packaged service has, or a higher port";

/// The low ports of the enabled listeners. Only a process with the capability
/// `CAP_NET_BIND_SERVICE` may open them.
pub fn privileged_ports(config: &Config, reader: &impl HostReader) -> Vec<(SchemaKey, u16)> {
    let first_free = reader
        .read(HostSource::FirstFreePort)
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(FIRST_FREE_PORT);
    let listeners = config.listeners.iter().enumerate();
    listeners
        .filter(|(_, listener)| listener.enabled)
        .filter_map(|(index, listener)| match &listener.bind {
            ListenerBind::Socket(address) => Some((index, address.port())),
            ListenerBind::Unix(_) => None,
        })
        .filter(|(_, port)| *port < first_free)
        .map(|(index, port)| {
            let key = SchemaKey::indexed("listeners.endpoint", index_u16(index), "bind");
            (key, port)
        })
        .collect()
}

/// Refuses the ports that this process may not open.
pub fn check_ports(config: &Config, reader: &impl HostReader) -> Result<(), ConfigReport> {
    let status = reader.read(HostSource::ProcStatus);
    let capabilities = status.and_then(|status| status_mask(&status, "CapEff:"));
    let mut sink = IssueSink::default();
    if capabilities.is_some_and(|mask| mask & (1_u64 << CAP_NET_BIND_SERVICE) == 0) {
        for (key, _port) in privileged_ports(config, reader) {
            let stage = ValidationStage::ListenerUnion;
            sink.push(stage, key, ConfigError::Conflict(PORT_RULE));
        }
    }
    sink.into_result(())
}
