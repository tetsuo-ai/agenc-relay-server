# Changes to redb 4.2.0

The source is the crates.io release of `redb` 4.2.0 with its tests, examples, fuzz targets and documentation left out.
The on-disk format, ordinary transactions and the crate version are unchanged.

The change adds a write transaction that cannot run out of disk space halfway:

- `Database::begin_write_bounded(AllocationAllowance)` debits every page extent and file extension from an allowance
  before the allocation happens.
- `PreparedTransaction` is the frozen result; its `publish` cannot allocate.
- `Database::reclaim_bounded` and `Database::persist_allocator_state_bounded` do the deferred cleanup and the close
  under the same accounting.
- `BoundedWriteTransaction::set_two_phase_commit` passes the setting through.
- `Builder::set_region_size` is public. A bounded database needs regions of at most half its allowance, because every
  file extension is charged at its full length.

The fork is maintained here and is not submitted upstream. To update it, unpack the new release, apply the same change
and run the storage tests.
