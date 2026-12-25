//! The `[accounts]` table.

use std::path::PathBuf;

use agenc_relay_crypto::{SEALING_PUBLIC_KEY_BYTES, SealingPublicKey};
use toml::Table;

use crate::bounds::MAX_CONTACTS;
use crate::document::{check_keys, optional_boolean, optional_string, optional_unsigned, string};
use crate::error::{ConfigError, IssueSink, SchemaKey};
use crate::paths::{PathResolver, optional_path};
use crate::scalar::{base64url, closed_enum};

pub(crate) const ACCOUNTS_KEYS: &[&str] = &[
    "access_token_key_file",
    "account_service_private_key_file",
    "account_service_public_key",
    "allow_guests",
    "default_allow_guest_dm",
    "default_direct_messages",
    "default_public_presence",
    "invitation_key_file",
    "max_contacts",
    "opaque_fake_credential_key_file",
    "opaque_server_setup_file",
    "registration",
];

/// Account registration policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RegistrationPolicy {
    /// Anyone may create an account.
    Open,
    /// An invitation from the coordinator is required.
    Invite,
    /// No new accounts.
    Closed,
}

impl RegistrationPolicy {
    /// Returns the configuration spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Invite => "invite",
            Self::Closed => "closed",
        }
    }
}

/// Default direct-message policy copied at account creation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum DirectMessageDefault {
    /// Accept direct messages from anyone.
    Allow,
    /// Accept only from contacts.
    Contacts,
    /// Refuse direct messages.
    Deny,
}

impl DirectMessageDefault {
    /// Returns the configuration spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Contacts => "contacts",
            Self::Deny => "deny",
        }
    }
}

/// The validated `[accounts]` table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountsConfig {
    /// Registration policy after the onion-only default rule.
    pub registration: RegistrationPolicy,
    /// Optional PASS admission token key.
    pub access_token_key_file: Option<PathBuf>,
    /// The key to which clients seal their account messages. Every node announces it, only the
    /// coordinator can open what is sealed to it.
    pub account_service_public_key: SealingPublicKey,
    /// File with the 32-byte private key that belongs to it. Coordinator only.
    pub account_service_private_key_file: Option<PathBuf>,
    /// File with the 32-byte key that makes and checks invitations. Coordinator only, needed for
    /// registration by invitation.
    pub invitation_key_file: Option<PathBuf>,
    /// File with the 128 bytes of the OPAQUE server keys. Coordinator only.
    pub opaque_server_setup_file: Option<PathBuf>,
    /// File with the 32-byte key that invents credentials for unknown logins. Coordinator only.
    pub opaque_fake_credential_key_file: Option<PathBuf>,
    /// Whether guests may register.
    pub allow_guests: bool,
    /// Default public presence copied at creation.
    pub default_public_presence: bool,
    /// Default guest direct-message policy copied at creation.
    pub default_allow_guest_dm: bool,
    /// Default direct-message policy copied at creation.
    pub default_direct_messages: DirectMessageDefault,
    /// Contact ceiling per account.
    pub max_contacts: u64,
}

const TABLE: &str = "accounts";

pub(crate) fn parse(
    table: &Table,
    resolver: &PathResolver,
    onion_only: bool,
    sink: &mut IssueSink,
) -> Option<AccountsConfig> {
    let key = |field| SchemaKey::new(TABLE, field);
    sink.field(key(""), check_keys(table, ACCOUNTS_KEYS))?;
    let flags = parse_flags(table, sink);
    let registration = sink.field(key("registration"), parse_registration(table, onion_only));
    let paths = parse_paths(table, resolver, sink);
    let account_service_public_key =
        sink.field(key("account_service_public_key"), parse_public_key(table));
    let default_direct_messages =
        sink.field(key("default_direct_messages"), parse_direct_messages(table));
    let max_contacts = sink.field(
        key("max_contacts"),
        optional_unsigned(table, "max_contacts").and_then(|value| MAX_CONTACTS.resolve(value)),
    );
    let flags = flags?;
    let paths = paths?;
    Some(AccountsConfig {
        registration: registration?,
        access_token_key_file: paths.access_token_key_file,
        account_service_public_key: account_service_public_key?,
        account_service_private_key_file: paths.account_service_private_key_file,
        invitation_key_file: paths.invitation_key_file,
        opaque_server_setup_file: paths.opaque_server_setup_file,
        opaque_fake_credential_key_file: paths.opaque_fake_credential_key_file,
        allow_guests: flags.allow_guests,
        default_public_presence: flags.default_public_presence,
        default_allow_guest_dm: flags.default_allow_guest_dm,
        default_direct_messages: default_direct_messages?,
        max_contacts: max_contacts?,
    })
}

fn parse_public_key(table: &Table) -> Result<SealingPublicKey, ConfigError> {
    let bytes =
        base64url::<SEALING_PUBLIC_KEY_BYTES>(string(table, "account_service_public_key")?)?;
    SealingPublicKey::from_slice(&bytes).map_err(|_| ConfigError::InvalidValue)
}

struct Flags {
    allow_guests: bool,
    default_public_presence: bool,
    default_allow_guest_dm: bool,
}

fn parse_flags(table: &Table, sink: &mut IssueSink) -> Option<Flags> {
    let mut flag = |field: &'static str, default: bool| {
        sink.field(
            SchemaKey::new(TABLE, field),
            optional_boolean(table, field).map(|value| value.unwrap_or(default)),
        )
    };
    let allow_guests = flag("allow_guests", true);
    let default_public_presence = flag("default_public_presence", false);
    let default_allow_guest_dm = flag("default_allow_guest_dm", false);
    Some(Flags {
        allow_guests: allow_guests?,
        default_public_presence: default_public_presence?,
        default_allow_guest_dm: default_allow_guest_dm?,
    })
}

fn parse_registration(table: &Table, onion_only: bool) -> Result<RegistrationPolicy, ConfigError> {
    // The default is `invite`, or `closed` for an onion-only endpoint.
    match optional_string(table, "registration")? {
        None if onion_only => Ok(RegistrationPolicy::Closed),
        None => Ok(RegistrationPolicy::Invite),
        Some(text) => closed_enum(
            text,
            &[
                ("open", RegistrationPolicy::Open),
                ("invite", RegistrationPolicy::Invite),
                ("closed", RegistrationPolicy::Closed),
            ],
        ),
    }
}

fn parse_direct_messages(table: &Table) -> Result<DirectMessageDefault, ConfigError> {
    match optional_string(table, "default_direct_messages")? {
        None => Ok(DirectMessageDefault::Allow),
        Some(text) => closed_enum(
            text,
            &[
                ("allow", DirectMessageDefault::Allow),
                ("contacts", DirectMessageDefault::Contacts),
                ("deny", DirectMessageDefault::Deny),
            ],
        ),
    }
}

struct Paths {
    access_token_key_file: Option<PathBuf>,
    account_service_private_key_file: Option<PathBuf>,
    invitation_key_file: Option<PathBuf>,
    opaque_server_setup_file: Option<PathBuf>,
    opaque_fake_credential_key_file: Option<PathBuf>,
}

fn parse_paths(table: &Table, resolver: &PathResolver, sink: &mut IssueSink) -> Option<Paths> {
    let mut path = |field: &'static str| {
        sink.field(
            SchemaKey::new(TABLE, field),
            optional_path(table, field, resolver),
        )
    };
    let access_token_key_file = path("access_token_key_file");
    let account_service_private_key_file = path("account_service_private_key_file");
    let invitation_key_file = path("invitation_key_file");
    let opaque_server_setup_file = path("opaque_server_setup_file");
    let opaque_fake_credential_key_file = path("opaque_fake_credential_key_file");
    Some(Paths {
        access_token_key_file: access_token_key_file?,
        account_service_private_key_file: account_service_private_key_file?,
        invitation_key_file: invitation_key_file?,
        opaque_server_setup_file: opaque_server_setup_file?,
        opaque_fake_credential_key_file: opaque_fake_credential_key_file?,
    })
}
