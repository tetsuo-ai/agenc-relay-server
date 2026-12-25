//! Records of the channel history, for the tests and for the seeds of the fuzz target.

use agenc_relay_domain::federation::SourceView;
use agenc_relay_domain::{ChannelNameValue, MessageKind, NicknameValue};
use agenc_relay_storage::StorageError;
use agenc_relay_storage::history_records::{
    HistoryAuthorizationBinding, HistoryCoordinatorResultRecord, HistoryMessageRecord,
    HistoryPageMetadata, HistoryRequestIdentity, HistoryResultStatus, HistoryRowReference,
};
use agenc_relay_types::{ChannelInstanceId, MessageId, PublicCloak, UserId};

pub(crate) fn message() -> Result<HistoryMessageRecord, StorageError> {
    Ok(HistoryMessageRecord {
        channel_id: ChannelInstanceId::from_bytes([1; 16]),
        channel_sequence: 1,
        message_id: MessageId::from_bytes([2; 16]),
        received_unix_milliseconds: 3_999_996_400_000,
        expires_unix_milliseconds: 4_000_000_000_000,
        retention_seconds: 3_600,
        channel_name: ChannelNameValue::parse("#history")
            .map_err(|_| StorageError::InvalidEncoding)?,
        sender: SourceView {
            user_id: UserId::from_bytes([3; 16]),
            nickname: NicknameValue::parse("Alice").map_err(|_| StorageError::InvalidEncoding)?,
            public_cloak: PublicCloak::from_components(*b"aaaaaaaaaa", *b"bbbbbbbbbbbbbbbb")
                .map_err(|_| StorageError::InvalidEncoding)?,
            account_label: None,
        },
        kind: MessageKind::Privmsg,
        tags: vec![("+example.org/test".into(), "value".into())],
        body: "retained message".into(),
    })
}

pub(crate) fn authorization() -> HistoryAuthorizationBinding {
    HistoryAuthorizationBinding {
        session_id: [3; 16],
        user_id: [4; 16],
        account_id: None,
        account_session_generation: 0,
        membership_revision: 2,
        history_authorization_generation: 3,
    }
}

pub(crate) fn request() -> HistoryRequestIdentity {
    HistoryRequestIdentity {
        replay_key: [5; 64],
        request_id: [6; 16],
        request_object_id: [7; 32],
        request_object: b"request-metadata".to_vec(),
    }
}

pub(crate) fn page() -> HistoryPageMetadata {
    HistoryPageMetadata {
        authorization: authorization(),
        channel_id: [1; 16],
        channel_name: "#history".into(),
        snapshot_token: [9; 32],
        state_cut: 10,
        page_sequence: 0,
        next_cursor: None,
        selected: vec![HistoryRowReference {
            channel_sequence: 1,
            message_id: [2; 16],
            received_unix_milliseconds: 100,
            expires_unix_milliseconds: 3_600_100,
        }],
        created_unix_milliseconds: 101,
        deadline_unix_milliseconds: 60_101,
    }
}

/// The answer of a coordinator that an edge has not yet taken.
pub(crate) fn coordinator_result() -> HistoryCoordinatorResultRecord {
    HistoryCoordinatorResultRecord {
        request: request(),
        original_result_object_id: [8; 32],
        page: page(),
        status: HistoryResultStatus::Available,
    }
}
