//! Where a listener listens: at a TCP address, or at a Unix socket of its own with the mode 0660 in
//! a directory with the mode 0750. How a connected socket sends is set here as well.

use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::ops::Deref;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use rustix::io::Errno;
use socket2::{Domain, SockAddr, SockRef, Socket, Type};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixListener};

/// The mode that the directory of a socket has to have.
pub const UNIX_SOCKET_DIRECTORY_MODE: u32 = 0o750;
/// The mode of a socket of the relay.
pub const UNIX_SOCKET_MODE: u32 = 0o660;

/// Where a listener listens.
pub enum ListenerSource {
    /// This literal address.
    Tcp(SocketAddr),
    /// This absolute path of a socket.
    Unix(PathBuf),
}

/// How many bytes that are not sent yet the kernel takes from the relay for one connection. A chat
/// line cannot overtake them.
const MAX_UNSENT_BYTES: u32 = 32_768;

/// Lets every line leave soon. It does not wait until the line before is confirmed, and only few
/// bytes are in front of it when the client reads slowly.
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

/// Where an open listener listens.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BoundAddress {
    /// At this address, with the port that the system has chosen if the listener did not name one.
    Tcp(SocketAddr),
    /// At the socket with this path.
    Unix(PathBuf),
}

/// Why a listener cannot open.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ListenerError {
    /// Its purpose needs TLS, and it has none.
    MissingTls,
    /// It has TLS, and its purpose needs none.
    UnexpectedTls,
    /// Its purpose needs a TCP address, and it has the path of a socket, or the other way round.
    SourceMismatch,
    /// The operating system does not let the relay use the socket.
    Bind,
    /// The operating system does not let the relay listen at this address, and says why.
    TcpBind(SocketAddr, Errno),
    /// The relay cannot have a socket at this path.
    UnixBind(PathBuf, Errno),
    /// The directory of its socket does not exist, or has another mode than 0750.
    SocketDirectory,
    /// Its socket cannot have the mode 0660.
    SocketPermissions,
    /// It takes no connection at all, or more than one with its purpose can have.
    ConnectionCeiling,
    /// It is for local administration and names nobody, or it names somebody for another purpose.
    AdminPolicy,
    /// The relay stops.
    Cancelled,
}

impl fmt::Display for ListenerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::TcpBind(address, error) => {
                return write!(formatter, "cannot listen at {address}: {error}");
            }
            Self::UnixBind(path, error) => {
                return write!(formatter, "cannot listen at {}: {error}", path.display());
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

/// An open listener.
pub(crate) enum BoundListener {
    Tcp(TcpListener),
    Unix(BoundUnixListener),
}

impl BoundListener {
    pub(crate) fn is_unix(&self) -> bool {
        matches!(self, Self::Unix(_))
    }
}

/// One that listens at a socket, together with the file of the socket.
pub(crate) struct BoundUnixListener {
    /// The first field, so that the file goes before the socket is closed. Until then no other file
    /// can have the same numbers.
    _file: SocketFile,
    listener: UnixListener,
}

impl Deref for BoundUnixListener {
    type Target = UnixListener;

    fn deref(&self) -> &Self::Target {
        &self.listener
    }
}

/// The file of a socket that a listener has made. It is removed together with the listener, unless
/// another one has taken its place in the meantime.
struct SocketFile {
    path: PathBuf,
    numbers: (u64, u64),
}

impl SocketFile {
    fn new(path: PathBuf) -> io::Result<Self> {
        let numbers = file_numbers(&path)?;
        Ok(Self { path, numbers })
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if file_numbers(&self.path).is_ok_and(|numbers| numbers == self.numbers) {
            let _removed = fs::remove_file(&self.path);
        }
    }
}

/// The device and the inode, which tell one file from another.
fn file_numbers(path: &Path) -> io::Result<(u64, u64)> {
    let metadata = fs::symlink_metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Opens a listener and says where it listens. Only a task of the runtime can call this.
pub(crate) fn bind(source: ListenerSource) -> Result<(BoundListener, BoundAddress), ListenerError> {
    match source {
        ListenerSource::Tcp(address) => {
            let listener = bind_tcp(address)
                .map_err(|error| ListenerError::TcpBind(address, errno(&error)))?;
            let address = listener.local_addr().map_err(|_| ListenerError::Bind)?;
            Ok((BoundListener::Tcp(listener), BoundAddress::Tcp(address)))
        }
        ListenerSource::Unix(path) => {
            let (listener, file) = bind_unix(&path)?;
            listener
                .set_nonblocking(true)
                .map_err(|_| ListenerError::Bind)?;
            let listener = UnixListener::from_std(listener).map_err(|_| ListenerError::Bind)?;
            let listener = BoundListener::Unix(BoundUnixListener {
                _file: file,
                listener,
            });
            Ok((listener, BoundAddress::Unix(path)))
        }
    }
}

fn errno(error: &io::Error) -> Errno {
    Errno::from_io_error(error).unwrap_or(Errno::INVAL)
}

/// Listens at an address, also if connections of the relay that ran before are still ending there.
fn bind_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    // After a start all clients come at once. As many can wait as the system allows.
    socket.listen(u32::MAX)
}

/// Whether a program listens at this socket. One that is left over refuses every connection. Any
/// other error means that the relay cannot tell.
fn is_in_use(path: &Path) -> io::Result<bool> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    let Err(error) = socket.connect(&SockAddr::unix(path)?) else {
        return Ok(true);
    };
    match error.kind() {
        io::ErrorKind::ConnectionRefused => Ok(false),
        // So many connections wait there that there is no room for this one.
        io::ErrorKind::WouldBlock => Ok(true),
        _ => Err(error),
    }
}

/// Makes a socket with the mode 0660. Its directory has to be there with the mode 0750. A socket
/// that is left over at the same path is replaced.
fn bind_unix(path: &Path) -> Result<(std::os::unix::net::UnixListener, SocketFile), ListenerError> {
    let parent = path.parent().ok_or(ListenerError::SocketDirectory)?;
    let directory = fs::symlink_metadata(parent).map_err(|_| ListenerError::SocketDirectory)?;
    if !directory.is_dir() || directory.permissions().mode() & 0o7777 != UNIX_SOCKET_DIRECTORY_MODE
    {
        return Err(ListenerError::SocketDirectory);
    }
    let refused = |error| ListenerError::UnixBind(path.to_path_buf(), error);
    let failed = |error: io::Error| refused(errno(&error));
    if let Ok(existing) = fs::symlink_metadata(path) {
        if !existing.file_type().is_socket() {
            return Err(refused(Errno::EXIST));
        }
        if is_in_use(path).map_err(failed)? {
            return Err(refused(Errno::ADDRINUSE));
        }
        fs::remove_file(path).map_err(failed)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(failed)?;
    let file = SocketFile::new(path.to_path_buf()).map_err(failed)?;
    fs::set_permissions(path, fs::Permissions::from_mode(UNIX_SOCKET_MODE))
        .map_err(|_| ListenerError::SocketPermissions)?;
    Ok((listener, file))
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

    /// A listener at a free port, which the system chooses.
    fn bind_anywhere() -> Result<(TcpListener, SocketAddr), ListenerError> {
        match bind(ListenerSource::Tcp(SocketAddr::from(([127, 0, 0, 1], 0))))? {
            (BoundListener::Tcp(listener), BoundAddress::Tcp(address)) => Ok((listener, address)),
            _ => Err(ListenerError::Bind),
        }
    }

    #[tokio::test]
    async fn a_listener_tells_which_free_port_it_has_taken() -> Result<(), ListenerError> {
        let (_listener, address) = bind_anywhere()?;
        assert_ne!(address.port(), 0);
        let refused = bind(ListenerSource::Tcp(address)).err();
        let in_use = ListenerError::TcpBind(address, Errno::ADDRINUSE);
        assert_eq!(refused, Some(in_use), "the first listener has the port");
        Ok(())
    }

    #[tokio::test]
    async fn a_listener_can_have_an_ipv6_address() {
        let address = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0));
        // Not every machine that runs the tests has such addresses.
        if std::net::TcpListener::bind(address).is_ok() {
            assert!(bind(ListenerSource::Tcp(address)).is_ok());
        }
    }

    #[tokio::test]
    async fn a_relay_can_start_again_while_its_last_connections_are_ending()
    -> Result<(), Box<dyn Error>> {
        let (listener, address) = bind_anywhere()?;
        let _client = std::net::TcpStream::connect(address)?;
        let (served, _) = listener.accept().await?;
        drop(served);
        drop(listener);
        assert!(bind(ListenerSource::Tcp(address)).is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn as_many_clients_can_wait_as_the_system_allows() -> Result<(), Box<dyn Error>> {
        let allowed = fs::read_to_string("/proc/sys/net/core/somaxconn")?;
        let (_listener, address) = bind_anywhere()?;
        let mut waiting = Vec::new();
        for _ in 0..allowed.trim().parse::<usize>()?.min(256) {
            let patience = std::time::Duration::from_secs(10);
            waiting.push(std::net::TcpStream::connect_timeout(&address, patience)?);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_socket_has_the_mode_0660_in_a_directory_with_the_mode_0750()
    -> Result<(), ListenerError> {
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
            bind(ListenerSource::Unix(regular.clone())).err(),
            Some(ListenerError::UnixBind(regular, Errno::EXIST))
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
    async fn a_socket_is_taken_over_only_if_nobody_listens_there() -> std::io::Result<()> {
        let directory = scratch("in-use");
        fs::create_dir(&directory)?;
        let mode = fs::Permissions::from_mode(UNIX_SOCKET_DIRECTORY_MODE);
        fs::set_permissions(&directory, mode)?;
        let path = directory.join("admin.sock");
        let bind_here = || bind(ListenerSource::Unix(path.clone()));

        let other = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        other.bind(&SockAddr::unix(&path)?)?;
        // Nobody takes the connections, so there is soon no room for more.
        other.listen(0)?;
        let in_use = ListenerError::UnixBind(path.clone(), Errno::ADDRINUSE);
        for _ in 0..3 {
            assert_eq!(bind_here().err(), Some(in_use.clone()));
        }

        drop(other);
        assert!(fs::symlink_metadata(&path)?.file_type().is_socket());
        assert!(bind_here().is_ok());

        // Nobody can connect to this one, and it is in use.
        let _other = std::os::unix::net::UnixDatagram::bind(&path)?;
        let unknown = ListenerError::UnixBind(path.clone(), Errno::PROTOTYPE);
        assert_eq!(bind_here().err(), Some(unknown));
        fs::remove_file(path)?;
        fs::remove_dir(directory)
    }

    #[tokio::test]
    async fn a_listener_removes_its_own_socket_and_no_other() -> Result<(), ListenerError> {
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
        assert!(fs::symlink_metadata(&removed_path).is_err());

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
            (replacement_metadata.dev(), replacement_metadata.ino())
        );

        drop(replacement);
        fs::remove_file(replaced_path).map_err(|_| ListenerError::Bind)?;
        fs::remove_dir(directory).map_err(|_| ListenerError::Bind)?;
        Ok(())
    }
}
