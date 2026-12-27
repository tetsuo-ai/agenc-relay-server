#![forbid(unsafe_code)]
//! The fields of a page of history go together.

use agenc_relay_federation_wire::access::opaque;
use agenc_relay_federation_wire::{
    CanonicalEncode, CodecError, DecodeBudget, FederationHash32, HistoryPage, ReplayKey,
    ResultHeader, SchemaObject, WireValue,
};
use agenc_relay_types::{
    FederationResultKind, NetworkId, OriginId, RequestId, ServerId, ServerIncarnation,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn authorization() -> Result<SchemaObject, CodecError> {
    SchemaObject::new(
        "FederationHistoryAuthorization",
        vec![
            opaque(&[1; 16])?,
            opaque(&[2; 16])?,
            opaque(b"")?,
            WireValue::Unsigned(0),
            WireValue::Unsigned(1),
            WireValue::Unsigned(1),
        ],
    )
}

fn message(sequence: u64, kind: u64, body: &[u8]) -> Result<SchemaObject, CodecError> {
    let nickname = SchemaObject::new("FederationNickname", vec![opaque(b"sam")?])?;
    let cloak = SchemaObject::new(
        "FederationPublicCloak",
        vec![opaque(b"aaaaaaaaaa")?, opaque(b"bbbbbbbbbbbbbbbb")?],
    )?;
    let source = SchemaObject::new(
        "FederationSourceView",
        vec![
            opaque(&[2; 16])?,
            WireValue::Structure(nickname),
            WireValue::Structure(cloak),
            opaque(b"")?,
        ],
    )?;
    SchemaObject::new(
        "FederationHistoryMessage",
        vec![
            opaque(&[3; 16])?,
            WireValue::Unsigned(sequence),
            WireValue::Unsigned(1),
            WireValue::Unsigned(3_600_001),
            WireValue::Unsigned(kind),
            WireValue::Structure(source),
            WireValue::Vector(Vec::new()),
            opaque(body)?,
        ],
    )
}

fn page(newest: u64, messages: Vec<SchemaObject>) -> Result<HistoryPage, CodecError> {
    let channel = SchemaObject::new("FederationChannelName", vec![opaque(b"#room")?])?;
    HistoryPage::new(SchemaObject::new(
        "result.history_page",
        vec![
            opaque(&[4; 16])?,
            WireValue::Structure(channel),
            WireValue::Structure(authorization()?),
            opaque(&[5; 32])?,
            WireValue::Unsigned(newest),
            WireValue::Unsigned(0),
            opaque(b"")?,
            WireValue::Vector(messages),
        ],
    )?)
}

fn header(kind: FederationResultKind) -> ResultHeader {
    ResultHeader {
        network_id: NetworkId::from_bytes([1; 32]),
        replay_key: ReplayKey {
            home_server_id: ServerId::from_bytes([2; 16]),
            server_incarnation: ServerIncarnation::from_bytes([3; 16]),
            origin_id: OriginId::from_bytes([4; 16]),
            origin_generation: 1,
            operation_sequence: 1,
        },
        request_id: RequestId::from_bytes([5; 16]),
        request_object_id: FederationHash32::from_bytes([6; 32]),
        result_kind: kind,
    }
}

#[test]
fn a_kept_message_has_a_text_of_one_line() {
    const PRIVMSG: u64 = 1;
    const NOTICE: u64 = 2;
    const TAGMSG: u64 = 3;
    assert!(message(1, PRIVMSG, b"hello").is_ok());
    assert!(message(1, NOTICE, b"").is_ok());
    assert!(message(1, TAGMSG, b"").is_err());
    assert!(message(1, PRIVMSG, b"a\nb").is_err());
    assert!(message(1, PRIVMSG, &[0xff]).is_err());
}

#[test]
fn a_page_has_at_most_seven_messages_in_order_and_none_is_later_than_the_answer() {
    let page_with = |newest, sequences: &[u64]| {
        let messages = sequences
            .iter()
            .map(|sequence| message(*sequence, 1, b"hello"));
        page(newest, messages.collect::<Result<_, _>>()?).map(|_| ())
    };
    assert_eq!(page_with(7, &[]), Ok(()));
    assert_eq!(page_with(7, &[7]), Ok(()));
    assert_eq!(page_with(7, &[1, 2, 3, 4, 5, 6, 7]), Ok(()));
    for sequences in [&[8][..], &[2, 1], &[2, 2]] {
        let refused = page_with(7, sequences);
        assert_eq!(refused, Err(CodecError::CrossReference), "{sequences:?}");
    }
    let eight = page_with(9, &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(eight, Err(CodecError::LengthAboveMaximum));
}

#[test]
fn history_results_with_and_without_messages_are_read_back() -> TestResult {
    for rows in [Vec::new(), vec![message(1, 1, b"hello")?]] {
        let page = page(1, rows)?;
        let object =
            header(FederationResultKind::HistoryPage).build(page.as_object(), Vec::new())?;
        let bytes = object.encode_canonical()?;
        let decoded = SchemaObject::decode_exact(
            "FederationResult",
            bytes.as_slice(),
            &mut DecodeBudget::new(1 << 20, 4096),
        )?;
        assert!(decoded == object);
    }
    let expired = SchemaObject::new("result.history_expired", vec![opaque(&[9; 32])?])?;
    header(FederationResultKind::HistoryExpired).build(&expired, Vec::new())?;
    Ok(())
}
