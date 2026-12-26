//! The requests, answers and notices of the service (sections 11.2 to 11.4 and 12).
//!
//! Every operation has a structure for its request, which implements [`Operation`]. The operation
//! says what the relay answers, so both sides write and read an answer with the same two
//! functions:
//!
//! ```
//! use agenc_relay_conversations::service::{Failure, FindAccount, Operation as _, Request};
//! use agenc_relay_conversations::{Encoded as _, EncodingError};
//!
//! # fn main() -> Result<(), EncodingError> {
//! // The client asks.
//! let nickname = "bob".to_owned();
//! let request = Request::from(FindAccount { nickname }).encode()?;
//! // The relay answers.
//! assert!(matches!(Request::decode(&request)?, Request::FindAccount(_)));
//! let answer = FindAccount::encode_answer(&Err(Failure::NotFound))?;
//! // The client reads the answer.
//! assert_eq!(FindAccount::decode_answer(&answer)?, Err(Failure::NotFound));
//! # Ok(())
//! # }
//! ```

use std::error::Error;
use std::fmt;

use agenc_relay_types::{AccountId, UserId};
use tls_codec::{Deserialize, Serialize, Size, TlsDeserialize, TlsSerialize, TlsSize};

use crate::encoding::{
    Ascii, Bytes, Encoded, EncodingError, Follows, List, OpaqueList, OrderedList, Text,
    at_most_one, flag, opaque,
};
use crate::identity::{ConversationId, DeviceId, RosterError};
use crate::limits::{
    DOWNLOAD_PART_BYTES, MAX_ACCOUNT_DEVICES, MAX_CHANNEL_NAME_BYTES, MAX_DOWNLOAD_BYTES,
    MAX_KEY_PACKAGE_BYTES, MAX_LINK_OBJECT_BYTES, MAX_LISTED, MAX_MESSAGE_BYTES, MAX_NAME_BYTES,
    MAX_NOTICE_ENTRY_BYTES, MAX_OBJECT_BYTES, MAX_ONE_TIME_PACKAGES, MAX_REASON_BYTES,
    MAX_ROSTER_BYTES, MAX_TOPIC_BYTES, MAX_TREE_BYTES,
};
use crate::link::{ApprovedLink, LinkApproved, LinkId, LinkMac, LinkRequest};
use crate::policy::JoinRule;

/// Bytes of an answer for which the caller pays one unit.
const BYTES_PER_UNIT: usize = 32_768;
/// So many accounts cost a unit. To see whether the caller may know somebody, the relay looks
/// through the conversations of that account.
const ACCOUNTS_PER_UNIT: usize = 10;
/// For lists that nothing but the length of the whole object limits.
const ANY: usize = MAX_LINK_OBJECT_BYTES;
/// The status before the result of an operation. The other statuses are the discriminants of
/// [`Failure`].
const OK: u8 = 0;

/// What the relay answers: the result of an operation, or why there is none.
pub type Answer<T> = Result<T, Failure>;

/// An operation of the service: the structure of its request, together with what the relay answers.
pub trait Operation: Into<Request> {
    /// The result of the operation.
    type Output: Serialize + Deserialize;

    /// Writes an answer to this operation.
    fn encode_answer(answer: &Answer<Self::Output>) -> Result<Vec<u8>, EncodingError> {
        let output = match answer {
            Ok(output) => output,
            Err(failure) => return failure.encode(),
        };
        let mut bytes = Vec::with_capacity(1 + output.tls_serialized_len());
        bytes.push(OK);
        output.tls_serialize(&mut bytes)?;
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(EncodingError::Limit);
        }
        Ok(bytes)
    }

    /// Reads an answer to this operation.
    fn decode_answer(bytes: &[u8]) -> Result<Answer<Self::Output>, EncodingError> {
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(EncodingError::Limit);
        }
        Ok(match bytes.split_first() {
            Some((&OK, output)) => Ok(Self::Output::tls_deserialize_exact(output)?),
            _ => Err(Failure::decode(bytes)?),
        })
    }
}

/// Defines [`Request`] and says for every operation its number and its result.
macro_rules! operations {
    ($($(#[$documentation:meta])* $name:ident = $number:tt -> $output:ty;)*) => {
        /// A request of a client.
        #[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
        #[repr(u8)]
        pub enum Request {
            $(
                $(#[$documentation])*
                #[tls_codec(discriminant = $number)]
                $name($name),
            )*
        }

        $(
            impl From<$name> for Request {
                fn from(request: $name) -> Self {
                    Self::$name(request)
                }
            }

            impl Operation for $name {
                type Output = $output;
            }
        )*
    };
}

operations! {
    /// Asks for the rosters of accounts.
    GetRosters = 1 -> RosterEntries;
    /// Installs a roster.
    PutRoster = 2 -> ();
    /// Asks for the names of accounts.
    DescribeAccounts = 3 -> Descriptions;
    /// Asks for the account with a nickname.
    FindAccount = 4 -> FoundAccount;
    /// Asks for the channel with a name.
    FindChannel = 5 -> ChannelInfo;
    /// Asks for the listed channels.
    ListChannels = 6 -> ChannelList;
    /// Opens a link.
    LinkOpen = 7 -> ();
    /// Asks for a link.
    LinkGet = 8 -> Link;
    /// Stores key packages.
    PutPackages = 9 -> ();
    /// Asks for key packages in order to add an account.
    ClaimPackages = 10 -> ClaimedPackages;
    /// Asks for the state of the device.
    Sync = 11 -> SyncResult;
    /// Creates or replaces a conversation.
    Create = 12 -> Created;
    /// Submits a commit.
    Commit = 13 -> Accepted;
    /// Leaves a channel or declines an invitation.
    Leave = 14 -> ();
    /// Submits a message.
    Send = 15 -> Accepted;
    /// Asks for log entries.
    Fetch = 16 -> Fetched;
    /// Asks for a part of a large object.
    Download = 17 -> DownloadPart;
    /// Says what the device has processed.
    Acknowledge = 18 -> ();
    /// Closes a conversation.
    Close = 19 -> ();
}

impl Encoded for Request {
    const MAX_BYTES: usize = MAX_OBJECT_BYTES;
}

impl Request {
    /// What the request costs of the caller's budget (section 11.5). `answer` is the length of the
    /// encoded answer. With 0 this is the least price, which the caller must have.
    #[must_use]
    pub const fn units(&self, answer: usize) -> usize {
        let least = match self {
            Self::Create(_) | Self::Commit(_) | Self::PutRoster(_) => 20,
            Self::ClaimPackages(_) => 10,
            Self::GetRosters(request) => request.accounts.len().div_ceil(ACCOUNTS_PER_UNIT),
            Self::DescribeAccounts(request) => request.accounts.len().div_ceil(ACCOUNTS_PER_UNIT),
            _ => 1,
        };
        let length = answer.div_ceil(BYTES_PER_UNIT);
        if length > least { length } else { least }
    }
}

/// An account and the roster that the caller has of it.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Known {
    /// The account.
    #[tls_codec(with = "opaque")]
    pub account: AccountId,
    /// The number of the roster, or 0 if the caller has none, even if it remembers a number.
    pub known: u64,
}

/// Asks for the rosters of 1 to 100 accounts.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct GetRosters {
    /// The accounts.
    #[tls_codec(with = "List::<1, MAX_LISTED>")]
    pub accounts: Vec<Known>,
}

/// What the relay says about the roster of one account.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum RosterEntry {
    /// The account has no roster, or the caller may not see it.
    #[tls_codec(discriminant = 0)]
    None,
    /// The caller has the newest one.
    #[tls_codec(discriminant = 1)]
    Unchanged,
    /// The newest roster.
    #[tls_codec(discriminant = 2)]
    Roster(#[tls_codec(with = "Bytes::<1, MAX_ROSTER_BYTES>")] Vec<u8>),
}

/// The answer to [`GetRosters`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct RosterEntries {
    /// One entry for each account in the order of the request. If not all fit into the answer, the
    /// last ones are missing, and the client asks for them again.
    #[tls_codec(with = "List::<0, MAX_LISTED>")]
    pub entries: Vec<RosterEntry>,
}

/// Installs a roster.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct PutRoster {
    /// The roster.
    #[tls_codec(with = "Bytes::<1, MAX_ROSTER_BYTES>")]
    pub roster: Vec<u8>,
    /// The number of the roster from which this one was made. If the relay holds another one, it
    /// answers `conflict`, so two devices never undo each other's changes. 0: the roster is not a
    /// change but only delivered, and the relay takes it if it is newer.
    pub replaces: u64,
    /// Approves a link in the same step. If the link does not exist, nothing is installed.
    #[tls_codec(with = "at_most_one")]
    pub approved: Option<LinkApproved>,
}

/// Asks for the names of 1 to 100 accounts.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct DescribeAccounts {
    /// The accounts.
    #[tls_codec(with = "OpaqueList::<1, MAX_LISTED>")]
    pub accounts: Vec<AccountId>,
}

/// The names of an account. They come from the server and prove nothing. Each is empty if there is
/// none or if the caller may not see the roster of the account.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Description {
    /// The public label of the account.
    #[tls_codec(with = "Text::<0, MAX_NAME_BYTES>")]
    pub label: String,
    /// A nickname that the account uses or reserved.
    #[tls_codec(with = "Text::<0, MAX_NAME_BYTES>")]
    pub nickname: String,
}

/// The answer to [`DescribeAccounts`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Descriptions {
    /// One description for each account in the order of the request.
    #[tls_codec(with = "List::<0, MAX_LISTED>")]
    pub descriptions: Vec<Description>,
}

/// Asks which account uses or reserved a nickname.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct FindAccount {
    /// The nickname.
    #[tls_codec(with = "Text::<1, MAX_NAME_BYTES>")]
    pub nickname: String,
}

/// The answer to [`FindAccount`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct FoundAccount {
    /// The account.
    #[tls_codec(with = "opaque")]
    pub account: AccountId,
}

/// Asks for a channel.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct FindChannel {
    /// The name with the `#`.
    #[tls_codec(with = "Text::<1, MAX_CHANNEL_NAME_BYTES>")]
    pub name: String,
}

/// What the relay says about a channel.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct ChannelInfo {
    /// The conversation.
    pub conversation: ConversationId,
    /// The canonical name.
    #[tls_codec(with = "Text::<1, MAX_CHANNEL_NAME_BYTES>")]
    pub name: String,
    /// The topic.
    #[tls_codec(with = "Text::<0, MAX_TOPIC_BYTES>")]
    pub topic: String,
    /// How a person enters.
    pub join: JoinRule,
    /// How many accounts have a device in the group.
    pub accounts: u32,
}

impl Follows for ChannelInfo {
    fn follows(&self, previous: &Self) -> bool {
        previous.name < self.name
    }
}

/// Asks for the listed channels.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct ListChannels {
    /// The name after which the answer starts. Empty for the start of the list.
    #[tls_codec(with = "Text::<0, MAX_CHANNEL_NAME_BYTES>")]
    pub after: String,
}

/// The answer to [`ListChannels`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct ChannelList {
    /// The channels, sorted by the bytes of their names.
    #[tls_codec(with = "OrderedList::<MAX_LISTED>")]
    pub channels: Vec<ChannelInfo>,
    /// Whether there are more after the last one.
    #[tls_codec(with = "flag")]
    pub more: bool,
}

/// Opens a link.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct LinkOpen {
    /// Names the link.
    pub link: LinkId,
    /// The keys of the new device.
    pub request: LinkRequest,
    /// Authenticates the request.
    pub request_mac: LinkMac,
}

/// Asks for a link.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct LinkGet {
    /// Names the link.
    pub link: LinkId,
}

/// The answer to [`LinkGet`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Link {
    /// The keys of the new device.
    pub request: LinkRequest,
    /// Authenticates the request.
    pub request_mac: LinkMac,
    /// What an old device approved, once it did.
    pub approved: Option<ApprovedLink>,
}

/// A key package as an `MLSMessage`.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Package(#[tls_codec(with = "Bytes::<1, MAX_KEY_PACKAGE_BYTES>")] pub Vec<u8>);

/// Stores key packages of the device.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct PutPackages {
    /// Replaces the last-resort key package. Empty if it stays.
    #[tls_codec(with = "Bytes::<0, MAX_KEY_PACKAGE_BYTES>")]
    pub last_resort: Vec<u8>,
    /// Adds one-time key packages.
    #[tls_codec(with = "List::<0, MAX_ONE_TIME_PACKAGES>")]
    pub one_time: Vec<Package>,
}

/// Asks for key packages in order to add an account to a conversation.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct ClaimPackages {
    /// The conversation.
    pub conversation: ConversationId,
    /// The account.
    #[tls_codec(with = "opaque")]
    pub account: AccountId,
}

/// A key package that the caller may use once.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Claimed {
    /// The device.
    #[tls_codec(with = "opaque")]
    pub device: DeviceId,
    /// Its key package.
    pub package: Package,
}

/// The answer to [`ClaimPackages`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct ClaimedPackages {
    /// One key package for each device of the account that has one and is not in the group.
    #[tls_codec(with = "List::<0, MAX_ACCOUNT_DEVICES>")]
    pub packages: Vec<Claimed>,
}

/// Asks for the state of the device.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Sync {}

/// How the device relates to a conversation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum Standing {
    /// The device is in the group.
    Member = 1,
    /// Another device of the account is in the group.
    Linked = 2,
    /// The policy names the account, and none of its devices is in the group.
    Invited = 3,
}

/// A conversation as the relay sees it.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct ConversationState {
    /// The conversation.
    pub conversation: ConversationId,
    /// The current epoch.
    pub epoch: u64,
    /// The number of the last entry, 0 if there is none.
    pub head: u64,
    /// The oldest entry that this device can read, or the number behind the last one if there is
    /// none. It is 0 for a device that is not in the group, and if a frozen conversation has no
    /// entries left.
    pub first: u64,
    /// Whether the conversation is frozen: it was replaced or has to be.
    #[tls_codec(with = "flag")]
    pub frozen: bool,
    /// Whether a Welcome waits for the device.
    #[tls_codec(with = "flag")]
    pub welcome: bool,
    /// How the device relates to the conversation.
    pub standing: Standing,
}

impl Follows for ConversationState {
    fn follows(&self, previous: &Self) -> bool {
        previous.conversation < self.conversation
    }
}

/// The answer to [`Sync`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct SyncResult {
    /// The number of the account's roster.
    pub roster_number: u64,
    /// How many one-time key packages nobody has claimed yet.
    pub one_time: u16,
    /// The Unix second in which the last-resort key package expires, or 0 if there is none.
    pub last_resort: u64,
    /// The conversations in which the account takes part, sorted by ID.
    #[tls_codec(with = "OrderedList::<ANY>")]
    pub conversations: Vec<ConversationState>,
}

/// Creates a conversation, or replaces one that cannot continue.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Create {
    /// The group information as an `MLSMessage`.
    #[tls_codec(with = "Bytes::<1, MAX_OBJECT_BYTES>")]
    pub group_info: Vec<u8>,
    /// The ratchet tree.
    #[tls_codec(with = "Bytes::<1, MAX_OBJECT_BYTES>")]
    pub ratchet_tree: Vec<u8>,
}

/// The answer to [`Create`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Created {
    /// The new conversation, or the direct conversation that the two people have already.
    pub conversation: ConversationId,
}

/// Submits a commit.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Commit {
    /// The conversation.
    pub conversation: ConversationId,
    /// The number of the last entry that the device has read. If it joins, this is the number of
    /// the group that it has seen.
    pub after: u64,
    /// The commit as an `MLSMessage`.
    #[tls_codec(with = "Bytes::<1, MAX_OBJECT_BYTES>")]
    pub commit: Vec<u8>,
    /// The group information of the epoch that the commit creates, as an `MLSMessage`.
    #[tls_codec(with = "Bytes::<1, MAX_OBJECT_BYTES>")]
    pub group_info: Vec<u8>,
    /// The Welcome for the added devices as an `MLSMessage`. Empty if the commit adds none.
    #[tls_codec(with = "Bytes::<0, MAX_OBJECT_BYTES>")]
    pub welcome: Vec<u8>,
}

/// The place of a commit or a message in the log.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Accepted {
    /// The number of the entry.
    pub sequence: u64,
    /// The server's time in Unix milliseconds.
    pub accepted_at: u64,
}

/// Leaves a channel with all devices of the account, or declines an invitation to it.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Leave {
    /// The conversation.
    pub conversation: ConversationId,
}

/// Submits a message.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Send {
    /// The conversation.
    pub conversation: ConversationId,
    /// The encrypted message as an `MLSMessage`.
    #[tls_codec(with = "Bytes::<1, MAX_MESSAGE_BYTES>")]
    pub message: Vec<u8>,
}

/// Asks for the entries that follow a number.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Fetch {
    /// The conversation.
    pub conversation: ConversationId,
    /// The number of the last entry that the device has.
    pub after: u64,
}

/// The answer to [`Fetch`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Fetched {
    /// As many of the entries as fit into one answer. There are no gaps between them.
    #[tls_codec(with = "OrderedList::<ANY>")]
    pub entries: Vec<LogEntry>,
    /// The number of the last entry of the log.
    pub head: u64,
}

/// An entry of the log of a conversation (section 8.1).
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct LogEntry {
    /// The number of the entry. Numbers start at 1 and have no gaps.
    pub sequence: u64,
    /// The server's time in Unix milliseconds.
    pub accepted_at: u64,
    /// What happened.
    pub event: Event,
}

impl Follows for LogEntry {
    fn follows(&self, previous: &Self) -> bool {
        previous.sequence.checked_add(1) == Some(self.sequence)
    }
}

impl Encoded for LogEntry {
    const MAX_BYTES: usize = MAX_OBJECT_BYTES;
}

/// What an entry of the log records.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum Event {
    /// A commit as an `MLSMessage`. It starts the next epoch.
    #[tls_codec(discriminant = 1)]
    Commit(#[tls_codec(with = "Bytes::<1, MAX_OBJECT_BYTES>")] Vec<u8>),
    /// An account has left. The server says so, nobody proves it.
    #[tls_codec(discriminant = 2)]
    Left(#[tls_codec(with = "opaque")] AccountId),
    /// An encrypted message as an `MLSMessage`.
    #[tls_codec(discriminant = 3)]
    Message(#[tls_codec(with = "Bytes::<1, MAX_MESSAGE_BYTES>")] Vec<u8>),
    /// The devices of an account changed. This is a hint to fetch its roster.
    #[tls_codec(discriminant = 4)]
    Directory(#[tls_codec(with = "opaque")] AccountId),
}

/// A large object that is read in parts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum Item {
    /// The Welcome for this device: a [`WelcomeObject`].
    Welcome = 1,
    /// The current group: a [`GroupObject`].
    Group = 2,
}

/// Asks for a part of a large object.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Download {
    /// The conversation.
    pub conversation: ConversationId,
    /// The object.
    pub item: Item,
    /// Where the part starts.
    pub offset: u64,
}

/// The answer to [`Download`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct DownloadPart {
    /// The epoch of the object. Parts of different epochs do not belong together.
    pub epoch: u64,
    /// The length of the whole object.
    pub total: u32,
    /// The part: 262,144 bytes, or fewer at the end of the object. Empty behind the end.
    #[tls_codec(with = "Bytes::<0, DOWNLOAD_PART_BYTES>")]
    pub part: Vec<u8>,
}

impl DownloadPart {
    /// Cuts the part that starts at `offset` out of an object.
    ///
    /// Behind the end the part is empty. A client asks for that if a shorter object has taken the
    /// place of the one that it was reading, and learns it from the epoch and the total.
    #[must_use]
    pub fn cut(epoch: u64, object: &[u8], offset: u64) -> Self {
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let rest = object.get(offset..).unwrap_or_default();
        let part = rest.get(..DOWNLOAD_PART_BYTES).unwrap_or(rest);
        Self {
            epoch,
            total: u32::try_from(object.len()).unwrap_or(u32::MAX),
            part: part.to_vec(),
        }
    }
}

/// Puts the parts of an object together again.
///
/// The client asks for the part at [`offset`](Self::offset) until [`push`](Self::push) returns the
/// object.
#[derive(Clone, Debug, Default)]
pub struct PartJoiner {
    epoch: u64,
    total: u32,
    object: Vec<u8>,
}

impl PartJoiner {
    /// Where the next part starts.
    #[must_use]
    pub fn offset(&self) -> u64 {
        u64::try_from(self.object.len()).unwrap_or(u64::MAX)
    }

    /// Takes the part at [`offset`](Self::offset). Returns the epoch and the object when this was
    /// the last part. If the object has changed since the first part, the download starts again.
    pub fn push(&mut self, part: DownloadPart) -> Result<Option<(u64, Vec<u8>)>, EncodingError> {
        let total = usize::try_from(part.total).map_err(|_| EncodingError::Limit)?;
        if total > MAX_DOWNLOAD_BYTES {
            return Err(EncodingError::Limit);
        }
        if !self.object.is_empty() && (part.epoch, part.total) != (self.epoch, self.total) {
            *self = Self::default();
            return Ok(None);
        }
        let expected = total.saturating_sub(self.object.len());
        if expected == 0 || part.part.len() != expected.min(DOWNLOAD_PART_BYTES) {
            return Err(EncodingError::Malformed);
        }
        (self.epoch, self.total) = (part.epoch, part.total);
        self.object.extend(part.part);
        if self.object.len() < total {
            return Ok(None);
        }
        let joined = std::mem::take(self);
        Ok(Some((joined.epoch, joined.object)))
    }
}

/// What a device needs to join with a Welcome.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct WelcomeObject {
    /// The number of the commit that added the device.
    pub sequence: u64,
    /// The Welcome as an `MLSMessage`.
    #[tls_codec(with = "Bytes::<1, MAX_OBJECT_BYTES>")]
    pub welcome: Vec<u8>,
    /// The ratchet tree of the epoch that the commit created.
    #[tls_codec(with = "Bytes::<1, MAX_TREE_BYTES>")]
    pub ratchet_tree: Vec<u8>,
}

impl Encoded for WelcomeObject {
    const MAX_BYTES: usize = MAX_DOWNLOAD_BYTES;
}

/// The current group, for a device that joins by itself.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct GroupObject {
    /// The number of the commit that created the epoch, or 0 for the first epoch.
    pub sequence: u64,
    /// The group information as an `MLSMessage`.
    #[tls_codec(with = "Bytes::<1, MAX_OBJECT_BYTES>")]
    pub group_info: Vec<u8>,
    /// The ratchet tree.
    #[tls_codec(with = "Bytes::<1, MAX_TREE_BYTES>")]
    pub ratchet_tree: Vec<u8>,
}

impl Encoded for GroupObject {
    const MAX_BYTES: usize = MAX_DOWNLOAD_BYTES;
}

/// A conversation and an entry of its log.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Position {
    /// The conversation.
    pub conversation: ConversationId,
    /// The number of the entry.
    pub sequence: u64,
}

/// Says that the device has processed all entries up to these.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Acknowledge {
    /// The last processed entry of each conversation.
    #[tls_codec(with = "List::<0, ANY>")]
    pub positions: Vec<Position>,
}

/// Closes a conversation.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Close {
    /// The conversation.
    pub conversation: ConversationId,
}

/// Why the relay did not carry out a request.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum Failure {
    /// The request is malformed or breaks a rule. Repeating it is useless.
    #[tls_codec(discriminant = 1)]
    Invalid {
        /// Printable ASCII, for diagnosis only.
        #[tls_codec(with = "Ascii::<0, MAX_REASON_BYTES>")]
        reason: String,
    },
    /// The caller is not allowed to do this.
    #[tls_codec(discriminant = 2)]
    Forbidden,
    /// The object does not exist, or the caller may not know about it.
    #[tls_codec(discriminant = 3)]
    NotFound,
    /// The conversation is in another epoch, or a device that the commit adds is no longer
    /// certified. The client reads the log, fetches the rosters and tries again.
    #[tls_codec(discriminant = 4)]
    Stale {
        /// The current epoch.
        epoch: u64,
        /// The number of the last entry.
        head: u64,
    },
    /// The relay holds another roster than the one from which this one was made, or one with this
    /// or a higher number. Or the name of the channel or the ID is taken.
    #[tls_codec(discriminant = 5)]
    Conflict,
    /// A budget is used up, or the relay has no room for this now. The client repeats the request
    /// later.
    #[tls_codec(discriminant = 6)]
    Busy {
        /// After how many milliseconds.
        retry_after: u32,
    },
    /// A size or count limit is reached.
    #[tls_codec(discriminant = 7)]
    Limit,
    /// The conversation is frozen: it was replaced or has to be.
    #[tls_codec(discriminant = 8)]
    Frozen,
    /// The requested entries no longer exist, or the device may not read them.
    #[tls_codec(discriminant = 9)]
    Trimmed {
        /// The oldest entry that the device can read.
        first: u64,
    },
    /// The relay cannot do this now: the coordinator cannot be reached, or the relay stops or does
    /// not know the time. The outcome is unknown, and the client repeats the request later.
    #[tls_codec(discriminant = 10)]
    Unavailable,
}

/// The answer to a request that is not carried out does not depend on the operation. The relay
/// writes it this way if it cannot decode the request.
impl Encoded for Failure {
    const MAX_BYTES: usize = 3 + MAX_REASON_BYTES;
}

impl Failure {
    /// [`Failure::Invalid`] with a reason. Characters that are not printable ASCII become question
    /// marks, and what is too long is cut off.
    #[must_use]
    pub fn invalid(reason: impl fmt::Display) -> Self {
        let printable = |character: char| {
            if matches!(character, ' '..='~') {
                character
            } else {
                '?'
            }
        };
        let reason = reason.to_string();
        Self::Invalid {
            reason: reason
                .chars()
                .take(MAX_REASON_BYTES)
                .map(printable)
                .collect(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Invalid { reason } => return write!(formatter, "invalid request: {reason}"),
            Self::Forbidden => "not allowed",
            Self::NotFound => "not found",
            Self::Stale { .. } => "the conversation has changed",
            Self::Conflict => "taken, or another roster is installed",
            Self::Busy { .. } => "a budget is used up, or the relay has no room for this now",
            Self::Limit => "a size or count limit is reached",
            Self::Frozen => "the conversation was replaced or has to be",
            Self::Trimmed { .. } => "the entries no longer exist, or the device may not read them",
            Self::Unavailable => "the relay cannot do this now",
        })
    }
}

impl Error for Failure {}

/// The answer to a request that cannot be decoded.
impl From<EncodingError> for Failure {
    fn from(error: EncodingError) -> Self {
        match error {
            EncodingError::Malformed => Self::invalid(error),
            EncodingError::Limit => Self::Limit,
        }
    }
}

/// The answer to a roster that is refused.
impl From<RosterError> for Failure {
    fn from(error: RosterError) -> Self {
        match error {
            RosterError::Encoding(error) => error.into(),
            RosterError::Overtaken | RosterError::Older | RosterError::Different => Self::Conflict,
            other => Self::invalid(other),
        }
    }
}

/// What the relay tells a client without being asked. Notices only save time: a client that never
/// gets one learns everything with [`Sync`] and [`Fetch`].
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum Notice {
    /// A new entry.
    #[tls_codec(discriminant = 1)]
    Entry {
        /// The conversation.
        conversation: ConversationId,
        /// The entry.
        entry: LogEntry,
    },
    /// There are new entries to fetch.
    #[tls_codec(discriminant = 2)]
    Advanced {
        /// The conversation.
        conversation: ConversationId,
        /// The number of the last entry.
        head: u64,
    },
    /// Something else changed for the device, or notices were lost.
    #[tls_codec(discriminant = 3)]
    Changed,
}

impl Encoded for Notice {
    const MAX_BYTES: usize = MAX_OBJECT_BYTES;
}

impl Notice {
    /// The notice about a new entry. An entry of more than 32 KiB is only announced.
    #[must_use]
    pub fn about(conversation: ConversationId, entry: LogEntry) -> Self {
        if entry.tls_serialized_len() > MAX_NOTICE_ENTRY_BYTES {
            Self::Advanced {
                conversation,
                head: entry.sequence,
            }
        } else {
            Self::Entry {
                conversation,
                entry,
            }
        }
    }
}

/// Shortens a list to its first elements that fit into one answer. This is for the entries of
/// [`RosterEntries`] and [`Fetched`].
#[must_use]
pub fn fit<T: Size>(mut list: Vec<T>) -> Vec<T> {
    // The status, the length of the list and the number after the list of `Fetched`.
    const REST: usize = 1 + 4 + 8;
    let mut room = MAX_OBJECT_BYTES - REST;
    let fitting = list
        .iter()
        .take_while(|element| {
            let left = room.checked_sub(element.tls_serialized_len());
            room = left.unwrap_or(0);
            left.is_some()
        })
        .count();
    list.truncate(fitting);
    list
}

/// A request on its way from an edge to the coordinator. The answer comes back as it is, with the
/// number of the call.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Call {
    /// The session that sent the request. The coordinator looks up its account and device itself.
    #[tls_codec(with = "opaque")]
    pub user: UserId,
    /// The encoded [`Request`].
    #[tls_codec(with = "Bytes::<1, MAX_OBJECT_BYTES>")]
    pub request: Vec<u8>,
}

/// A notice on its way from the coordinator to an edge.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Notify {
    /// The sessions that get the notice. An empty list means all sessions of devices, so the
    /// coordinator does not send a notice for which it found no session.
    #[tls_codec(with = "OpaqueList::<0, ANY>")]
    pub users: Vec<UserId>,
    /// The encoded [`Notice`].
    #[tls_codec(with = "Bytes::<1, MAX_OBJECT_BYTES>")]
    pub notice: Vec<u8>,
}

impl Encoded for Call {
    const MAX_BYTES: usize = MAX_LINK_OBJECT_BYTES;
}

impl Encoded for Notify {
    const MAX_BYTES: usize = MAX_LINK_OBJECT_BYTES;
}
