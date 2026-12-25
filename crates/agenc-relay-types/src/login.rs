//! The names of the login mechanisms.

use crate::LoginMechanism;

impl LoginMechanism {
    /// All mechanisms, in the order in which they are advertised.
    pub const ALL: [Self; 3] = [Self::Password, Self::Device, Self::Create];

    /// The name with `AUTHENTICATE`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Password => "AGENC-PASSWORD",
            Self::Device => "AGENC-DEVICE",
            Self::Create => "AGENC-CREATE",
        }
    }

    /// The mechanism with this name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|mechanism| mechanism.name() == name)
    }
}
