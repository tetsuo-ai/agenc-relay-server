//! How the memory of the relay is divided, and what connections and allocations cost.

use agenc_relay_crypto::CRYPTO_WORKER_RESERVED_BYTES;
use agenc_relay_types::CLIENT_PHYSICAL_LINE_BYTES;

use crate::error::ConfigError;
use crate::listeners::ListenerPurpose;

/// The allocator gives memory in multiples of this.
pub const MEMORY_QUANTUM_BYTES: u64 = 4_096;
/// What the allocator needs for itself beside each allocation.
pub const ALLOCATION_BOOKKEEPING_BYTES: u64 = 256;
/// What the connection of a client costs while it is open.
pub const CLIENT_CONNECTION_BASE_BYTES: u64 = 65_536;
/// What the connection of an operator costs while it is open.
pub const ADMIN_CONNECTION_BASE_BYTES: u64 = 65_536;
/// What a connection costs besides during its TLS handshake.
pub const TLS_SETUP_INCREMENT_BYTES: u64 = 262_144;
/// What a connection costs besides while it becomes a WebSocket.
pub const WEBSOCKET_SETUP_INCREMENT_BYTES: u64 = 65_536;

/// What a link to another relay needs while it is open.
const LINK_BASE_BYTES: u64 = 262_144;
/// As much as a link holds of what it has received.
const LINK_INPUT_BYTES: u64 = 16_777_216;

/// At least this much is for all that the relay does not count. It is an eighth of the budget if
/// that is more.
const MIN_UNCOUNTED_BYTES: u64 = 268_435_456;
/// What the storage needs for one batch: its rows twice, its manifest, and 8 MiB for the indexes.
const STORAGE_BATCH_BYTES: u64 = 58_720_240;
/// While the storage writes one batch, it can take the next one.
const STORAGE_BATCHES: u64 = 2;

/// Returns the part of the budget that is set aside for all that the relay does not count.
#[must_use]
pub fn uncounted_memory(budget_bytes: u64) -> u64 {
    MIN_UNCOUNTED_BYTES.max(budget_bytes.div_ceil(8))
}

/// Returns the pool that the connections share: the rest of the budget after the parts that are
/// set aside. It is an error if these do not fit into the budget.
pub fn memory_pool(budget_bytes: u64, crypto_workers: u64) -> Result<u64, ConfigError> {
    let crypto = crypto_workers
        .checked_mul(CRYPTO_WORKER_RESERVED_BYTES)
        .ok_or(ConfigError::Overflow)?;
    budget_bytes
        .checked_sub(uncounted_memory(budget_bytes))
        .and_then(|rest| rest.checked_sub(STORAGE_BATCHES * STORAGE_BATCH_BYTES))
        .and_then(|rest| rest.checked_sub(crypto))
        .ok_or(ConfigError::InvalidValue)
}

/// Returns what one allocation costs. An empty one is free. `None` means that it is too large to
/// be counted.
#[must_use]
pub const fn allocation_charge(bytes: u64) -> Option<u64> {
    if bytes == 0 {
        return Some(0);
    }
    let Some(needed) = bytes.checked_add(ALLOCATION_BOOKKEEPING_BYTES) else {
        return None;
    };
    needed
        .div_ceil(MEMORY_QUANTUM_BYTES)
        .checked_mul(MEMORY_QUANTUM_BYTES)
}

/// Returns the memory without which no connection of this kind can work: its base, and its
/// handshake or one command, whichever needs more.
pub(crate) fn working_set(purpose: ListenerPurpose, parsed_arena_bytes: u64) -> Option<u64> {
    let line = allocation_charge(CLIENT_PHYSICAL_LINE_BYTES)?;
    let command = allocation_charge(parsed_arena_bytes)?.checked_add(line)?;
    let (base, handshake, work) = match purpose {
        ListenerPurpose::ClientTls | ListenerPurpose::ClientOnion => (
            CLIENT_CONNECTION_BASE_BYTES,
            TLS_SETUP_INCREMENT_BYTES,
            command,
        ),
        ListenerPurpose::ClientWss => (
            CLIENT_CONNECTION_BASE_BYTES,
            TLS_SETUP_INCREMENT_BYTES + WEBSOCKET_SETUP_INCREMENT_BYTES,
            command,
        ),
        ListenerPurpose::Federation => (
            LINK_BASE_BYTES,
            TLS_SETUP_INCREMENT_BYTES,
            allocation_charge(LINK_INPUT_BYTES)?,
        ),
        ListenerPurpose::AdminLocal => (ADMIN_CONNECTION_BASE_BYTES, 0, line),
        ListenerPurpose::AdminTls => (ADMIN_CONNECTION_BASE_BYTES, TLS_SETUP_INCREMENT_BYTES, line),
    };
    base.checked_add(handshake.max(work))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_allocation_costs_whole_pages_with_what_the_allocator_needs() {
        for (bytes, charge) in [
            (0, 0),
            (1, 4_096),
            (3_840, 4_096),
            (3_841, 8_192),
            (7_936, 8_192),
            (7_937, 12_288),
            (8_703, 12_288),
        ] {
            assert_eq!(allocation_charge(bytes), Some(charge), "{bytes}");
        }
        for bytes in [u64::MAX, u64::MAX - ALLOCATION_BOOKKEEPING_BYTES] {
            assert_eq!(allocation_charge(bytes), None, "{bytes}");
        }
    }

    #[test]
    fn the_pool_is_what_the_other_parts_leave() {
        let storage = 117_440_480;
        for (budget, workers, uncounted, crypto) in [
            (6_442_450_944, 4, 805_306_368, 301_989_888),
            // An eighth of less than 2 GiB would not be enough for what is not counted.
            (2_147_483_648, 1, 268_435_456, 75_497_472),
            (1_073_741_824, 2, 268_435_456, 150_994_944),
            // An eighth is rounded up.
            (2_147_483_649, 1, 268_435_457, 75_497_472),
        ] {
            assert_eq!(
                memory_pool(budget, workers),
                Ok(budget - uncounted - storage - crypto),
                "{budget} bytes for {workers} workers"
            );
        }
    }

    #[test]
    fn the_parts_that_are_set_aside_have_to_fit_into_the_budget() {
        let set_aside = 268_435_456 + 117_440_480 + 75_497_472;
        assert_eq!(memory_pool(set_aside, 1), Ok(0));
        for budget in [0, 268_435_455, 268_435_456 + 117_440_479, set_aside - 1] {
            let pool = memory_pool(budget, 1);
            assert_eq!(pool, Err(ConfigError::InvalidValue), "{budget} bytes");
        }
        assert_eq!(memory_pool(u64::MAX, u64::MAX), Err(ConfigError::Overflow));
    }

    #[test]
    fn every_kind_of_connection_needs_its_base_and_its_largest_step() {
        let arena = 32_768;
        for (purpose, base, step) in [
            (ListenerPurpose::ClientTls, 65_536, 262_144),
            (ListenerPurpose::ClientOnion, 65_536, 262_144),
            (ListenerPurpose::ClientWss, 65_536, 327_680),
            (ListenerPurpose::Federation, 262_144, 16_781_312),
            (ListenerPurpose::AdminLocal, 65_536, 12_288),
            (ListenerPurpose::AdminTls, 65_536, 262_144),
        ] {
            assert_eq!(
                working_set(purpose, arena),
                Some(base + step),
                "{purpose:?}"
            );
        }
        // A command can need more than the handshake.
        let large_command = 1_048_576 + 4_096 + 12_288;
        let client = working_set(ListenerPurpose::ClientTls, 1_048_576);
        assert_eq!(client, Some(65_536 + large_command));
        assert_eq!(working_set(ListenerPurpose::ClientTls, u64::MAX), None);
    }
}
