//! Stopped restore of a verified backup.

use agenc_relay_config::MaintenanceStorageConfig;
use agenc_relay_storage::{
    FilesystemCause, RestoreCommandReceipt, RestoreCommandRequest, StorageError,
    execute_restore_command,
};

use super::OfflineError;

/// Restores only a fully admitted source.
///
/// A free-space refusal is reported apart from every other storage failure: it wrote
/// nothing, and the same command with `--resume` continues once space is available.
pub fn execute_stopped_restore(
    request: RestoreCommandRequest,
    config: &MaintenanceStorageConfig,
) -> Result<RestoreCommandReceipt, OfflineError> {
    if request.network_id != config.network_id || request.server_id != config.server_id {
        return Err(OfflineError::InvalidRequest);
    }
    execute_restore_command(request).map_err(|error| match error {
        StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity) => {
            OfflineError::InsufficientCapacity
        }
        _ => OfflineError::Storage,
    })
}
