//! The typed view of a page of history.

use agenc_relay_types::ChannelInstanceId;

use crate::access::{expect_schema, fixed, optional_fixed, structure, unsigned_u32, vector};
use crate::{CodecError, SchemaObject};

/// One page of a channel's history, as the coordinator has read it for one session.
#[derive(Eq, PartialEq)]
pub struct HistoryPage(SchemaObject);

impl HistoryPage {
    /// Takes an object that has been checked. The result around it limits its size.
    pub fn new(object: SchemaObject) -> Result<Self, CodecError> {
        expect_schema(&object, "result.history_page")?;
        Ok(Self(object))
    }

    /// The page as an object.
    #[must_use]
    pub const fn as_object(&self) -> &SchemaObject {
        &self.0
    }

    /// A copy of the object, to be sent in a result.
    pub fn to_object(&self) -> Result<SchemaObject, CodecError> {
        self.0.try_clone()
    }

    /// The channel.
    pub fn channel_id(&self) -> Result<ChannelInstanceId, CodecError> {
        fixed(&self.0, "channel_instance_id").map(ChannelInstanceId::from_bytes)
    }

    /// The token of the answer that the page belongs to.
    pub fn snapshot_token(&self) -> Result<[u8; 32], CodecError> {
        fixed(&self.0, "snapshot_token")
    }

    /// The page's number, from 0.
    pub fn page_sequence(&self) -> Result<u32, CodecError> {
        unsigned_u32(&self.0, "page_sequence")
    }

    /// What the edge asks for the next page with, if there is one.
    pub fn next_cursor(&self) -> Result<Option<[u8; 32]>, CodecError> {
        optional_fixed(&self.0, "next_cursor")
    }

    /// Whom the page was read for, a `FederationHistoryAuthorization`.
    pub fn authorization(&self) -> Result<&SchemaObject, CodecError> {
        structure(&self.0, "authorization")
    }

    /// The messages, oldest first.
    pub fn messages(&self) -> Result<&[SchemaObject], CodecError> {
        vector(&self.0, "messages")
    }
}
