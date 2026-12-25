//! Why the registration state machine ends a connection.

/// Why a connection ends.
#[derive(Eq, PartialEq)]
pub enum ConnectionEnd {
    /// The client sent `QUIT`, with this reason.
    Quit(String),
    /// What the client sends no longer consists of lines, for this reason.
    BrokenStream(&'static str),
    /// Nothing more comes from the client: it has closed its side, or the connection broke.
    EndOfStream,
    /// The client did not register in time.
    RegistrationTimeout,
    /// The client did not answer a `PING` in time.
    PingTimeout,
    /// The access token is wrong, or there is none.
    WrongAccessToken,
    /// The owner of the sessions did not take the client.
    RegistrationRefused,
}

impl ConnectionEnd {
    /// What the client reads about it, and the users that shared a channel with it.
    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::Quit(reason) => reason,
            Self::BrokenStream(reason) => reason,
            Self::EndOfStream => "connection closed",
            Self::RegistrationTimeout => "Registration timed out",
            Self::PingTimeout => "Ping timeout",
            Self::WrongAccessToken => "Access token rejected",
            Self::RegistrationRefused => "Registration rejected",
        }
    }
}
