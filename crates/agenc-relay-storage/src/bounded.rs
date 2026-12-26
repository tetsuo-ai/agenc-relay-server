//! How much one operation may make the files grow.
//!
//! An operation starts only if the disk has room for [`MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH`]
//! bytes above the reserve, so it must not take more than that. redb counts every page that a
//! transaction writes and every extension of the file before it makes them, and nothing is given
//! back to the count. A transaction that would go beyond is refused and leaves the database as it
//! was; only the nonces that were drawn for it are used up.

use crate::{
    FilesystemCause, MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH, ROLLBACK_GUARD_BYTES, StorageError,
};

/// What the inode of a new guard may take. Some file systems make inodes only when they need them,
/// and then 64 of 512 bytes at once.
const GUARD_INODE_BYTES: u64 = 32_768;

/// The size of the regions into which redb divides a database file.
///
/// The file grows by two regions at the most, and all of that counts for the transaction that needs
/// it. So two regions have to be much less than one operation may take. The header of the file says
/// which size it was made with.
pub(crate) const LIVE_DATABASE_REGION_BYTES: u64 = 64 * 1024 * 1024;

/// Greatest number of freed-page records that one collection removes.
///
/// A record names up to 400 pages. A small operation leaves one record and the largest ones about
/// 130, so a collection always removes more than one operation adds, and no backlog stays. So many
/// records of small operations take about 5 ms, and full ones about 40.
pub(crate) const MAX_DEFERRED_RECLAIM_RECORDS: usize = 1_024;

/// What is left for the transactions of one operation: that which reserves nonces, the one that
/// does the work, and the one that collects freed pages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OperationAllowance {
    remaining: u64,
}

impl OperationAllowance {
    /// Returns what an operation begins with. Room for one new guard is set aside, whether the
    /// operation comes to it or not. No operation needs two.
    pub(crate) fn new(block_size: u64) -> Result<Self, StorageError> {
        let remaining = MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH
            .checked_sub(guard_replacement_charge(block_size)?)
            .ok_or(StorageError::Overflow)?;
        Ok(Self { remaining })
    }

    /// Leaves no more than `cap` bytes, so that a test need not write 256 MiB.
    #[must_use]
    pub(crate) fn capped(self, cap: Option<u64>) -> Self {
        Self {
            remaining: self.remaining.min(cap.unwrap_or(u64::MAX)),
        }
    }

    /// Returns what the next transaction may take.
    pub(crate) const fn allowance(self) -> redb::AllocationAllowance {
        redb::AllocationAllowance::new(self.remaining)
    }

    /// Subtracts what a transaction has taken.
    pub(crate) fn charge(&mut self, bytes: u64) -> Result<(), StorageError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or(StorageError::Overflow)?;
        Ok(())
    }
}

/// Returns what the disk needs for a new guard while the old one is still there: the file, one block
/// for its name in the directory, and its inode.
pub(crate) fn guard_replacement_charge(block_size: u64) -> Result<u64, StorageError> {
    let guard_bytes = u64::try_from(ROLLBACK_GUARD_BYTES).map_err(|_| StorageError::Overflow)?;
    let file = round_up_to_blocks(guard_bytes, block_size)?;
    let inode = round_up_to_blocks(GUARD_INODE_BYTES, block_size)?;
    file.checked_add(block_size)
        .and_then(|bytes| bytes.checked_add(inode))
        .ok_or(StorageError::Overflow)
}

/// Returns what so many bytes take on the disk, which stores whole blocks.
pub(crate) fn round_up_to_blocks(bytes: u64, block_size: u64) -> Result<u64, StorageError> {
    if block_size == 0 {
        return Err(StorageError::FilesystemRejected(
            FilesystemCause::Unsupported,
        ));
    }
    bytes
        .div_ceil(block_size)
        .checked_mul(block_size)
        .ok_or(StorageError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: u64 = MAX_STORAGE_TRANSACTION_PHYSICAL_GROWTH;

    #[test]
    fn a_new_guard_counts_in_whole_blocks() -> Result<(), StorageError> {
        assert_eq!(guard_replacement_charge(4_096)?, 4_096 + 4_096 + 32_768);
        assert_eq!(guard_replacement_charge(512)?, 512 + 512 + 32_768);
        assert_eq!(guard_replacement_charge(65_536)?, 65_536 * 3);
        assert_eq!(round_up_to_blocks(0, 4_096)?, 0);
        assert_eq!(round_up_to_blocks(1, 4_096)?, 4_096);
        assert_eq!(round_up_to_blocks(4_096, 4_096)?, 4_096);
        assert_eq!(round_up_to_blocks(4_097, 4_096)?, 8_192);
        assert_eq!(
            round_up_to_blocks(1, 0),
            Err(StorageError::FilesystemRejected(
                FilesystemCause::Unsupported
            ))
        );
        assert_eq!(
            round_up_to_blocks(u64::MAX, 4_096),
            Err(StorageError::Overflow)
        );
        Ok(())
    }

    #[test]
    fn the_transactions_of_an_operation_share_its_allowance() -> Result<(), StorageError> {
        let guard = guard_replacement_charge(4_096)?;
        let mut allowance = OperationAllowance::new(4_096)?;
        assert_eq!(allowance.allowance().bytes(), G - guard);
        allowance.charge(G - guard - 1)?;
        assert_eq!(allowance.allowance().bytes(), 1);
        allowance.charge(1)?;
        assert_eq!(allowance.allowance().bytes(), 0);
        assert_eq!(allowance.charge(1), Err(StorageError::Overflow));
        assert_eq!(allowance.allowance().bytes(), 0);
        assert_eq!(OperationAllowance::new(G), Err(StorageError::Overflow));
        Ok(())
    }

    #[test]
    fn a_cap_only_lowers_the_allowance() -> Result<(), StorageError> {
        let allowance = OperationAllowance::new(4_096)?;
        assert_eq!(allowance.capped(None), allowance);
        assert_eq!(allowance.capped(Some(u64::MAX)), allowance);
        assert_eq!(allowance.capped(Some(10)).allowance().bytes(), 10);
        Ok(())
    }
}
