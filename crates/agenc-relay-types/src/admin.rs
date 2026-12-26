//! What operators may do.

use std::fmt;

use crate::ValidationError;

/// A permission of an operator, for all commands of one kind. There is none for everything.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AdminPermission {
    /// See the figures, and look at users, accounts and channels.
    Observe,
    /// Let the relay read its configuration again.
    Configure,
    /// End sessions.
    Sessions,
    /// Suspend accounts and restore them.
    Accounts,
    /// Close channels, set them aside and delete their history.
    Channels,
    /// Connect the relay with others and separate it from them.
    Federation,
    /// Write backups.
    Backup,
    /// Read the audit log.
    Audit,
    /// Stop the relay and restart it.
    Process,
}

impl AdminPermission {
    /// All permissions.
    pub const ALL: [Self; 9] = [
        Self::Observe,
        Self::Configure,
        Self::Sessions,
        Self::Accounts,
        Self::Channels,
        Self::Federation,
        Self::Backup,
        Self::Audit,
        Self::Process,
    ];

    /// Reads the name of a permission.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        match text {
            "observe" => Ok(Self::Observe),
            "configure" => Ok(Self::Configure),
            "sessions" => Ok(Self::Sessions),
            "accounts" => Ok(Self::Accounts),
            "channels" => Ok(Self::Channels),
            "federation" => Ok(Self::Federation),
            "backup" => Ok(Self::Backup),
            "audit" => Ok(Self::Audit),
            "process" => Ok(Self::Process),
            _ => Err(ValidationError::InvalidCharacter),
        }
    }

    /// The name in a configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Configure => "configure",
            Self::Sessions => "sessions",
            Self::Accounts => "accounts",
            Self::Channels => "channels",
            Self::Federation => "federation",
            Self::Backup => "backup",
            Self::Audit => "audit",
            Self::Process => "process",
        }
    }

    const fn bit(self) -> u16 {
        match self {
            Self::Observe => 1,
            Self::Configure => 1 << 1,
            Self::Sessions => 1 << 2,
            Self::Accounts => 1 << 3,
            Self::Channels => 1 << 4,
            Self::Federation => 1 << 5,
            Self::Backup => 1 << 6,
            Self::Audit => 1 << 7,
            Self::Process => 1 << 8,
        }
    }
}

impl fmt::Display for AdminPermission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The permissions of an operator.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct AdminPermissionSet(u16);

impl AdminPermissionSet {
    /// No permission.
    pub const EMPTY: Self = Self(0);

    /// Adds a permission, and tells whether it was missing.
    pub fn insert(&mut self, permission: AdminPermission) -> bool {
        let bit = permission.bit();
        let inserted = self.0 & bit == 0;
        self.0 |= bit;
        inserted
    }

    /// Whether it has this permission.
    #[must_use]
    pub const fn contains(self, permission: AdminPermission) -> bool {
        self.0 & permission.bit() != 0
    }

    /// Whether it has no permission at all.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Reads a list of names. It has at least one, and none of them twice.
    pub fn from_names<'a>(
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, ValidationError> {
        let mut set = Self::EMPTY;
        for name in names {
            let permission = AdminPermission::parse(name)?;
            if !set.insert(permission) {
                return Err(ValidationError::NonCanonical);
            }
        }
        if set.is_empty() {
            return Err(ValidationError::Empty);
        }
        Ok(set)
    }
}

#[cfg(test)]
mod tests {
    use super::{AdminPermission, AdminPermissionSet};
    use crate::ValidationError;

    #[test]
    fn each_permission_has_one_name() {
        for permission in AdminPermission::ALL {
            assert_eq!(AdminPermission::parse(permission.as_str()), Ok(permission));
            assert_eq!(permission.to_string(), permission.as_str());
        }
        for name in ["*", "", "Observe", "observe ", "admin"] {
            let refused = Err(ValidationError::InvalidCharacter);
            assert_eq!(AdminPermission::parse(name), refused);
        }
    }

    #[test]
    fn an_operator_has_the_permissions_that_are_listed() {
        let names = AdminPermission::ALL.map(AdminPermission::as_str);
        let all = AdminPermissionSet::from_names(names).unwrap();
        let none = AdminPermissionSet::EMPTY;
        assert!(none.is_empty() && !all.is_empty());
        for permission in AdminPermission::ALL {
            let one = AdminPermissionSet::from_names([permission.as_str()]).unwrap();
            let has_only_this = |other| one.contains(other) == (other == permission);
            assert!(AdminPermission::ALL.into_iter().all(has_only_this));
            assert!(all.contains(permission) && !none.contains(permission));
        }
        for (names, error) in [
            (&["observe", "observe"][..], ValidationError::NonCanonical),
            (&["observe", "*"], ValidationError::InvalidCharacter),
            (&[], ValidationError::Empty),
        ] {
            assert_eq!(
                AdminPermissionSet::from_names(names.iter().copied()),
                Err(error)
            );
        }
    }
}
