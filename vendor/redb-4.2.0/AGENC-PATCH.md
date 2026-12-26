# Changes to redb 4.2.0

The source is the crates.io release of `redb` 4.2.0 with its tests, examples, fuzz targets and documentation left out.
The on-disk format, ordinary transactions and the crate version are unchanged.

One change adds a write transaction that cannot run out of disk space halfway:

- `Database::begin_write_bounded(AllocationAllowance)` debits every page extent and file extension from an allowance
  before the allocation happens.
- `PreparedTransaction` is the frozen result; its `publish` cannot allocate.
- `Database::reclaim_bounded` and `Database::persist_allocator_state_bounded` do the deferred cleanup and the close
  under the same accounting.
- `Builder::set_region_size` is public. A bounded database needs regions of at most half its allowance, because every
  file extension is charged at its full length.

The other change checks every page that is read from the file. Upstream compares the checksums only when it repairs a
database, so a damaged page can make it panic, read without end or return wrong rows.

- A page has to fit the checksum that the page above it names. If it does not, the caller gets
  `StorageError::Corrupted`. Only pages that fit are cached.
- `TableDefinition::with_self_checked_rows` is for a table whose rows show by themselves whether they are damaged. A
  leaf page of it that does not fit is still used, as long as its rows can be told apart. So the damage costs only the
  rows that it hits. The table can then have more or fewer rows than its header says.
- A subtree that a multimap table has just made has the checksum `DEFERRED` instead of 0, like all other pages of a
  running transaction, whose checksums come with the commit.
- An opening that needs no repair compares the checksums of all system tables. Upstream reads the lists of freed pages
  only for the first commit, which would fail again after every opening.

`Database::has_failed` says whether an operation on the file has failed, because the database is of no use then until it
is opened again.

A read-only opening returns `DatabaseError::RepairAborted` only for a file that an ordinary opening would repair. If the
header or the length of the file cannot be right, it returns the error of an ordinary opening.

The fork is maintained here and is not submitted upstream. To update it, unpack the new release, apply the same changes,
and run its tests and those of the storage. One of its tests has to fail: `corrupted_btree_descent` damages the first
page of a table and expects that the table can still be opened. Here this is the error.
