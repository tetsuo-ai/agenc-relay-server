//! Where a listener listens: at a literal TCP address, or at a Unix socket of
//! its own with mode 0660 inside a directory of mode 0750.
//!
//! How a connected socket sends is set here as well.

use std::error::Error;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::ops::Deref;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use socket2::SockRef;
use tokio::net::{TcpListener, TcpStream, UnixListener};

use crate::RuntimeError;

/// Mode of the directory that holds a daemon-owned socket.
pub const UNIX_SOCKET_DIRECTORY_MODE: u32 = 0o750;
/// Mode of a daemon-owned socket.
pub const UNIX_SOCKET_MODE: u32 = 0o660;

/// Where a listener listens.
pub enum ListenerSource {
    /// This literal address.
    Tcp(SocketAddr),
    /// This absolute path of a socket.
    Unix(PathBuf),
}

/// How many bytes that are not sent yet the kernel takes from the relay for one
/// connection. A chat line cannot overtake them.
const MAX_UNSENT_BYTES: u32 = 32_768;

/// Lets every line leave soon. It does not wait until the line before is
/// confirmed, and only few bytes are in front of it when the client reads
/// slowly.
pub(crate) fn send_promptly(stream: &TcpStream) {
    // The connection works without these settings too, only more slowly.
    let _set = stream.set_nodelay(true);
    let _set = SockRef::from(stream).set_tcp_notsent_lowat(MAX_UNSENT_BYTES);
}

/// Opens a connection that sends [promptly](send_promptly).
pub(crate) async fn connect(address: SocketAddr) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect(address).await?;
    send_promptly(&stream);
    Ok(stream)
}

/// Whether [`send_promptly`] was called for this connection.
#[cfg(test)]
pub(crate) fn sends_promptly(stream: &TcpStream) -> std::io::Result<bool> {
    let limit = SockRef::from(stream).tcp_notsent_lowat()?;
    Ok(stream.nodelay()? && limit == MAX_UNSENT_BYTES)
}

/// The address a listener ended up bound to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BoundAddress {
    /// A TCP address, with the ephemeral port resolved.
    Tcp(SocketAddr),
    /// A Unix socket path.
    Unix(PathBuf),
}

/// Closed failures while opening or running listeners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListenerError {
    /// A TLS purpose was configured without a TLS configuration.
    MissingTls,
    /// A plain purpose was configured with a TLS configuration.
    UnexpectedTls,
    /// The source and the purpose disagree about TCP versus Unix sockets.
    SourceMismatch,
    /// The socket could not be bound.
    Bind,
    /// The operating system refused to bind one configured TCP address. The
    /// address is the operator's own listener configuration and the kind is
    /// the closed `std::io::ErrorKind`, so the failure names which listener
    /// collided and why without carrying any peer data.
    TcpBind {
        /// The configured listener address the bind was attempted on.
        address: SocketAddr,
        /// The portable class of the operating-system refusal.
        kind: std::io::ErrorKind,
        /// The raw `errno`, when the platform reported one.
        os_error: Option<i32>,
    },
    /// The Unix socket directory is absent or not mode 0750.
    SocketDirectory,
    /// The socket mode could not be set to 0660.
    SocketPermissions,
    /// The connection ceiling was zero or above the hard maximum.
    ConnectionCeiling,
    /// A local-admin purpose and its UID/GID policy disagreed.
    AdminPolicy,
    /// The parent token was cancelled before the listeners opened.
    Cancelled,
}

impl fmt::Display for ListenerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::TcpBind {
                address,
                kind,
                os_error,
            } => {
                write!(
                    formatter,
                    "listener socket could not be bound: address={address} error={}",
                    bind_error_name(*kind)
                )?;
                return match os_error {
                    Some(code) => write!(formatter, " os_error={code}"),
                    None => Ok(()),
                };
            }
            Self::MissingTls => "listener purpose requires a TLS configuration",
            Self::UnexpectedTls => "listener purpose does not use TLS",
            Self::SourceMismatch => "listener source does not match its purpose",
            Self::Bind => "listener socket could not be bound",
            Self::SocketDirectory => "socket directory is absent or not mode 0750",
            Self::SocketPermissions => "socket mode could not be set to 0660",
            Self::ConnectionCeiling => "listener connection ceiling is out of range",
            Self::AdminPolicy => "local administrative admission policy is invalid",
            Self::Cancelled => "listener set was cancelled before opening",
        };
        formatter.write_str(message)
    }
}

impl Error for ListenerError {}

/// Names a bind refusal by its POSIX symbol where the class has one, so an
/// operator reads `EADDRINUSE` rather than a locale-dependent sentence.
const fn bind_error_name(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::AddrInUse => "EADDRINUSE",
        std::io::ErrorKind::AddrNotAvailable => "EADDRNOTAVAIL",
        std::io::ErrorKind::PermissionDenied => "EACCES",
        _ => "bind_refused",
    }
}

impl From<ListenerError> for RuntimeError {
    fn from(_: ListenerError) -> Self {
        Self::InvalidValue
    }
}

/// A bound, non-blocking listener ready for the accept loop.
pub(crate) enum BoundListener {
    Tcp(TcpListener),
    Unix(BoundUnixListener),
}

impl BoundListener {
    pub(crate) fn is_unix(&self) -> bool {
        matches!(self, Self::Unix(_))
    }
}

/// A Tokio Unix listener that owns its filesystem path.
pub(crate) struct BoundUnixListener {
    listener: UnixListener,
    _owned_path: OwnedUnixSocketPath,
}

impl Deref for BoundUnixListener {
    type Target = UnixListener;

    fn deref(&self) -> &Self::Target {
        &self.listener
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SocketIdentity {
    device: u64,
    inode: u64,
}

impl SocketIdentity {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }

    fn matches(self, metadata: &fs::Metadata) -> bool {
        metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
    }
}

/// Removal authority for the filesystem node created by one successful bind.
///
/// The containing directory is validated as mode 0750 before binding. Cleanup
/// still compares the current node with the recorded device and inode so a
/// replacement socket is never mistaken for the node this process created.
struct OwnedUnixSocketPath {
    path: PathBuf,
    identity: SocketIdentity,
}

impl OwnedUnixSocketPath {
    fn new(path: PathBuf) -> Result<Self, ListenerError> {
        let metadata = fs::symlink_metadata(&path).map_err(|_| ListenerError::Bind)?;
        if !metadata.file_type().is_socket() {
            return Err(ListenerError::Bind);
        }
        Ok(Self {
            path,
            identity: SocketIdentity::from_metadata(&metadata),
        })
    }
}

impl Drop for OwnedUnixSocketPath {
    fn drop(&mut self) {
        let Ok(current) = fs::symlink_metadata(&self.path) else {
            return;
        };
        if self.identity.matches(&current) {
            let _removed = fs::remove_file(&self.path);
        }
    }
}

/// Opens the listener and returns it with its address.
///
/// Registers the socket with the current Tokio reactor, so this runs inside
/// the runtime, which is where `ListenerSet::start` is called.
pub(crate) fn bind(source: ListenerSource) -> Result<(BoundListener, BoundAddress), ListenerError> {
    match source {
        ListenerSource::Tcp(address) => {
            let listener =
                std::net::TcpListener::bind(address).map_err(|error| ListenerError::TcpBind {
                    address,
                    kind: error.kind(),
                    os_error: error.raw_os_error(),
                })?;
            listener
                .set_nonblocking(true)
                .map_err(|_| ListenerError::Bind)?;
            let address = listener.local_addr().map_err(|_| ListenerError::Bind)?;
            let listener = TcpListener::from_std(listener).map_err(|_| ListenerError::Bind)?;
            Ok((BoundListener::Tcp(listener), BoundAddress::Tcp(address)))
        }
        ListenerSource::Unix(path) => {
            let (listener, owned_path) = bind_unix(&path)?;
            listener
                .set_nonblocking(true)
                .map_err(|_| ListenerError::Bind)?;
            let listener = UnixListener::from_std(listener).map_err(|_| ListenerError::Bind)?;
            let listener = BoundListener::Unix(BoundUnixListener {
                listener,
                _owned_path: owned_path,
            });
            Ok((listener, BoundAddress::Unix(path)))
        }
    }
}

/// Binds a daemon-owned socket: the parent directory must already exist
/// with mode 0750, a stale socket file is replaced, and the new socket is
/// set to mode 0660 before it is returned.
fn bind_unix(
    path: &Path,
) -> Result<(std::os::unix::net::UnixListener, OwnedUnixSocketPath), ListenerError> {
    let parent = path.parent().ok_or(ListenerError::SocketDirectory)?;
    let directory = fs::symlink_metadata(parent).map_err(|_| ListenerError::SocketDirectory)?;
    if !directory.is_dir() || directory.permissions().mode() & 0o7777 != UNIX_SOCKET_DIRECTORY_MODE
    {
        return Err(ListenerError::SocketDirectory);
    }
    if let Ok(existing) = fs::symlink_metadata(path) {
        if !existing.file_type().is_socket() {
            return Err(ListenerError::Bind);
        }
        fs::remove_file(path).map_err(|_| ListenerError::Bind)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(|_| ListenerError::Bind)?;
    let owned_path = OwnedUnixSocketPath::new(path.to_path_buf())?;
    fs::set_permissions(path, fs::Permissions::from_mode(UNIX_SOCKET_MODE))
        .map_err(|_| ListenerError::SocketPermissions)?;
    Ok((listener, owned_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let unique = format!(
            "agenc-socket-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        );
        std::env::temp_dir().join(unique)
    }

    #[tokio::test]
    async fn a_connection_that_the_relay_opens_sends_promptly() -> std::io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let stream = connect(listener.local_addr()?).await?;
        assert!(sends_promptly(&stream)?);
        let other = TcpStream::connect(listener.local_addr()?).await?;
        assert!(!sends_promptly(&other)?, "it is not the default");
        Ok(())
    }

    #[tokio::test]
    async fn tcp_sources_bind_and_report_the_resolved_port() -> Result<(), ListenerError> {
        let (listener, address) = bind(ListenerSource::Tcp(SocketAddr::from(([127, 0, 0, 1], 0))))?;
        assert!(!listener.is_unix());
        let BoundAddress::Tcp(expected) = address else {
            return Err(ListenerError::Bind);
        };
        assert_ne!(expected.port(), 0);
        let refused = bind(ListenerSource::Tcp(expected)).err();
        assert!(
            matches!(
                refused,
                Some(ListenerError::TcpBind {
                    address,
                    kind: std::io::ErrorKind::AddrInUse,
                    os_error: Some(_),
                }) if address == expected
            ),
            "the port is held by the first listener: {refused:?}"
        );
        let text = refused.map(|error| error.to_string()).unwrap_or_default();
        assert!(text.contains(&expected.to_string()), "{text}");
        assert!(text.contains("EADDRINUSE"), "{text}");
        Ok(())
    }

    #[test]
    fn a_refused_tcp_bind_names_its_address_and_every_refusal_class() {
        let address = SocketAddr::from(([127, 0, 0, 1], 6_697));
        for (kind, os_error, expected) in [
            (
                std::io::ErrorKind::AddrInUse,
                Some(98),
                "address=127.0.0.1:6697 error=EADDRINUSE os_error=98",
            ),
            (
                std::io::ErrorKind::AddrNotAvailable,
                Some(99),
                "address=127.0.0.1:6697 error=EADDRNOTAVAIL os_error=99",
            ),
            (
                std::io::ErrorKind::PermissionDenied,
                Some(13),
                "address=127.0.0.1:6697 error=EACCES os_error=13",
            ),
            (
                std::io::ErrorKind::Other,
                None,
                "address=127.0.0.1:6697 error=bind_refused",
            ),
        ] {
            let text = ListenerError::TcpBind {
                address,
                kind,
                os_error,
            }
            .to_string();
            assert_eq!(
                text,
                format!("listener socket could not be bound: {expected}")
            );
        }
    }

    #[tokio::test]
    async fn unix_sources_require_a_0750_directory_and_set_0660() -> Result<(), ListenerError> {
        let directory = scratch("dir");
        std::fs::create_dir(&directory).map_err(|_| ListenerError::Bind)?;
        let path = directory.join("onion.sock");
        assert_eq!(
            bind(ListenerSource::Unix(path.clone())).err(),
            Some(ListenerError::SocketDirectory),
            "default directory mode is not 0750"
        );
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o750))
            .map_err(|_| ListenerError::Bind)?;
        let (listener, address) = bind(ListenerSource::Unix(path.clone()))?;
        assert!(listener.is_unix());
        assert_eq!(address, BoundAddress::Unix(path.clone()));
        let mode = std::fs::symlink_metadata(&path)
            .map_err(|_| ListenerError::Bind)?
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, UNIX_SOCKET_MODE);
        drop(listener);
        let (_, _) = bind(ListenerSource::Unix(path.clone()))?;
        let regular = directory.join("regular");
        std::fs::write(&regular, b"x").map_err(|_| ListenerError::Bind)?;
        assert_eq!(
            bind(ListenerSource::Unix(regular)).err(),
            Some(ListenerError::Bind)
        );
        assert_eq!(
            bind(ListenerSource::Unix(PathBuf::from("/"))).err(),
            Some(ListenerError::SocketDirectory)
        );
        assert_eq!(
            bind(ListenerSource::Unix(
                directory.join("missing").join("x.sock")
            ))
            .err(),
            Some(ListenerError::SocketDirectory)
        );
        let _ = std::fs::remove_dir_all(directory);
        Ok(())
    }

    #[tokio::test]
    async fn owned_unix_path_cleanup_preserves_a_replacement_inode() -> Result<(), ListenerError> {
        let directory = scratch("owned-cleanup");
        fs::create_dir(&directory).map_err(|_| ListenerError::Bind)?;
        fs::set_permissions(
            &directory,
            fs::Permissions::from_mode(UNIX_SOCKET_DIRECTORY_MODE),
        )
        .map_err(|_| ListenerError::Bind)?;

        let removed_path = directory.join("removed.sock");
        let (owned, _) = bind(ListenerSource::Unix(removed_path.clone()))?;
        drop(owned);
        assert!(
            fs::symlink_metadata(&removed_path).is_err(),
            "dropping a daemon-owned listener removes its socket path"
        );

        let replaced_path = directory.join("replaced.sock");
        let (owned, _) = bind(ListenerSource::Unix(replaced_path.clone()))?;
        let owned_metadata =
            fs::symlink_metadata(&replaced_path).map_err(|_| ListenerError::Bind)?;
        fs::remove_file(&replaced_path).map_err(|_| ListenerError::Bind)?;
        let replacement = std::os::unix::net::UnixListener::bind(&replaced_path)
            .map_err(|_| ListenerError::Bind)?;
        let replacement_metadata =
            fs::symlink_metadata(&replaced_path).map_err(|_| ListenerError::Bind)?;
        assert_ne!(
            (owned_metadata.dev(), owned_metadata.ino()),
            (replacement_metadata.dev(), replacement_metadata.ino())
        );

        drop(owned);
        let retained = fs::symlink_metadata(&replaced_path).map_err(|_| ListenerError::Bind)?;
        assert_eq!(
            (retained.dev(), retained.ino()),
            (replacement_metadata.dev(), replacement_metadata.ino()),
            "owned cleanup must not unlink a replacement socket"
        );

        drop(replacement);
        fs::remove_file(replaced_path).map_err(|_| ListenerError::Bind)?;
        fs::remove_dir(directory).map_err(|_| ListenerError::Bind)?;
        Ok(())
    }

    #[test]
    fn errors_render_fixed_text_and_map_to_invalid_value() {
        for error in [
            ListenerError::MissingTls,
            ListenerError::UnexpectedTls,
            ListenerError::SourceMismatch,
            ListenerError::Bind,
            ListenerError::SocketDirectory,
            ListenerError::SocketPermissions,
            ListenerError::ConnectionCeiling,
            ListenerError::Cancelled,
        ] {
            assert!(error.to_string().is_ascii());
            assert_eq!(RuntimeError::from(error), RuntimeError::InvalidValue);
        }
    }
}
