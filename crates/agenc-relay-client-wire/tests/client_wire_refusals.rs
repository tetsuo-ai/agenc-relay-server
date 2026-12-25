#![forbid(unsafe_code)]

//! Refusals and state transitions of the capability, framing, tag, WebSocket,
//! renderer and registration layers.

use std::error::Error;
use std::io;

use agenc_relay_client_wire::{
    AccessTokenPolicy, CapError, CapRequestReply, CapabilityProfile, CapabilitySpec,
    CapabilityState, ClientWebSocketFrame, ConnectionEnd, FramedLine, FramingError,
    KEEPALIVE_IDLE_MILLIS, KEEPALIVE_PONG_MILLIS, MAX_CLIENT_ONLY_TAGS, MAX_CLIENT_TAG_DATA_BYTES,
    MAX_COMMAND_BYTES, MAX_CORRELATION_TAG_BYTES, MessageParseError, MessageTag, OutputBudget,
    RegistrationAction, RegistrationError, RegistrationEvent, RegistrationGrammarError,
    RegistrationOutcome, RegistrationPhase, RegistrationState, RenderError, ReplyKind,
    SafeReplyContext, SafeReplyDescription, StreamFramer, TagError, WebSocketEvent,
    WebSocketOpcode, WebSocketSubprotocol, WebSocketWire, WireMessage, isupport_messages,
    numeric_reply, parse_client_tags, parse_message, render_tags, split_capability_lines,
    standard_reply,
};
use agenc_relay_types::{ChannelName, NetworkId, Nickname, PublicErrorCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

struct Permit(usize);

struct ExactBudget(usize);

impl OutputBudget for ExactBudget {
    type Permit = Permit;

    fn try_reserve_exact(&mut self, bytes: usize) -> Result<Self::Permit, RenderError> {
        if bytes != self.0 {
            return Err(RenderError::ReservationFailed);
        }
        Ok(Permit(bytes))
    }
}

#[test]
fn capability_profiles_cover_errors_dependencies_changes_and_splitting()
-> Result<(), Box<dyn Error>> {
    assert_eq!(
        CapabilitySpec::new("not-registered", None).err(),
        Some(CapError::UnknownCapability)
    );
    assert_eq!(
        CapabilitySpec::new("batch", Some("")).err(),
        Some(CapError::InvalidValue)
    );
    assert_eq!(
        CapabilitySpec::new("batch", Some("two words")).err(),
        Some(CapError::InvalidValue)
    );
    assert_eq!(
        CapabilitySpec::new("batch", Some("value")).err(),
        Some(CapError::InvalidValue)
    );
    assert_eq!(
        CapabilitySpec::new("sasl", None).err(),
        Some(CapError::InvalidValue)
    );

    let batch = CapabilitySpec::new("batch", None)?;
    assert_eq!(batch.name(), "batch");
    assert_eq!(batch.value(), None);
    let message_tags = CapabilitySpec::new("message-tags", None)?;
    let labeled = CapabilitySpec::new("labeled-response", None)?;
    let notify = CapabilitySpec::new("cap-notify", None)?;
    for (name, value) in [("agenc.ag/privacy", "v1"), ("sts", "duration=31536000")] {
        assert_eq!(CapabilitySpec::new(name, Some(value))?.value(), Some(value));
    }
    assert_eq!(
        CapabilityProfile::new(vec![labeled.try_clone()?]).err(),
        Some(CapError::InvalidAdvertisement)
    );
    let batch_profile =
        CapabilityProfile::new(vec![message_tags.try_clone()?, batch.try_clone()?])?;

    let mut state = CapabilityState::default();
    state.end()?;
    assert_eq!(state.end(), Err(CapError::InvalidState));
    assert_eq!(state.ls(false, &batch_profile)?, ["message-tags", "batch"]);
    assert_eq!(
        CapabilityProfile::new(vec![
            message_tags.try_clone()?,
            batch.try_clone()?,
            batch.try_clone()?,
        ])
        .err(),
        Some(CapError::InvalidAdvertisement)
    );
    assert_eq!(
        CapabilityProfile::new(vec![labeled.try_clone()?]).err(),
        Some(CapError::InvalidAdvertisement)
    );
    assert!(state.blocks_registration());
    assert!(!state.enabled("cap-notify"));
    assert!(matches!(
        state.request("", &batch_profile)?,
        CapRequestReply::Nak(_)
    ));
    assert!(matches!(
        state.request("unknown", &batch_profile)?,
        CapRequestReply::Nak(_)
    ));
    assert!(matches!(
        state.request("batch=value", &batch_profile)?,
        CapRequestReply::Nak(_)
    ));
    assert!(matches!(
        state.request("-", &batch_profile)?,
        CapRequestReply::Nak(_)
    ));
    state.end()?;
    assert_eq!(state.end(), Err(CapError::InvalidState));

    let dependency_profile = CapabilityProfile::new(vec![
        message_tags.try_clone()?,
        batch.try_clone()?,
        labeled.try_clone()?,
    ])?;
    let mut dependency_state = CapabilityState::default();
    assert!(matches!(
        dependency_state.request("labeled-response", &dependency_profile)?,
        CapRequestReply::Nak(_)
    ));
    assert!(matches!(
        dependency_state.request("batch labeled-response", &dependency_profile)?,
        CapRequestReply::Ack(_)
    ));
    assert!(matches!(
        dependency_state.request("message-tags batch labeled-response", &dependency_profile)?,
        CapRequestReply::Ack(_)
    ));
    assert!(matches!(
        dependency_state.request(
            "-labeled-response -batch -message-tags",
            &dependency_profile
        )?,
        CapRequestReply::Ack(_)
    ));

    let mut state_302 = CapabilityState::default();
    let notify_profile = CapabilityProfile::new(vec![
        notify.try_clone()?,
        message_tags.try_clone()?,
        batch.try_clone()?,
    ])?;
    state_302.ls(true, &notify_profile)?;
    assert!(state_302.enabled("cap-notify"));
    assert!(matches!(
        state_302.request("-cap-notify", &notify_profile)?,
        CapRequestReply::Nak(_)
    ));

    assert_eq!(
        split_capability_lines(&["long-token".to_owned()], 4).err(),
        Some(CapError::LineBudget)
    );
    let empty = split_capability_lines(&[], 0)?;
    assert_eq!(empty.len(), 1);
    let empty_line = empty.first().ok_or_else(test_error)?;
    assert!(empty_line.capabilities.is_empty());
    assert!(!empty_line.continuation);
    let split = split_capability_lines(&["aa".to_owned(), "bb".to_owned()], 2)?;
    assert_eq!(split.len(), 2);
    assert!(split.first().ok_or_else(test_error)?.continuation);
    assert!(!split.last().ok_or_else(test_error)?.continuation);
    Ok(())
}

#[test]
fn framing_parser_and_tags_cover_all_peer_controlled_error_classes() -> Result<(), Box<dyn Error>> {
    let mut framer = StreamFramer::new()?;
    framer.finish()?;
    framer.timeout()?;
    let progress = framer.feed(b"\r\n", |_| {})?;
    assert_eq!(progress.empty_lines, 1);
    framer.feed(b"\r", |_| {})?;
    assert_eq!(framer.finish(), Err(FramingError::UnexpectedEof));
    framer.feed(b"\r", |_| {})?;
    assert_eq!(framer.timeout(), Err(FramingError::TimedOut));

    let unterminated_tags = format!("@{}\r\n", "a".repeat(MAX_CLIENT_TAG_DATA_BYTES));
    let mut emitted = None;
    let progress = framer.feed(unterminated_tags.as_bytes(), |line| {
        emitted = line.ok().map(|line| line.as_str().to_owned());
    })?;
    assert_eq!(progress.messages, 1);
    let emitted = emitted.ok_or_else(test_error)?;
    assert_eq!(
        parse_message(FramedLine::new(&emitted)?).err(),
        Some(MessageParseError::UnterminatedTags)
    );
    let tagged_command = format!("@a {}\r\n", "A".repeat(MAX_COMMAND_BYTES + 1));
    let mut refusal = None;
    framer.feed(tagged_command.as_bytes(), |line| {
        refusal = line.err().map(|line| line.error());
    })?;
    assert_eq!(refusal, Some(FramingError::LineTooLong));

    assert_eq!(
        parse_message(FramedLine::new("@tag")?).err(),
        Some(MessageParseError::UnterminatedTags)
    );
    assert!(matches!(
        parse_message(FramedLine::new("@ PING")?),
        Err(MessageParseError::Tags(TagError::InvalidKey))
    ));
    assert_eq!(
        parse_message(FramedLine::new(":prefix PING")?).err(),
        Some(MessageParseError::ClientPrefix)
    );
    assert_eq!(
        parse_message(FramedLine::new("123 target")?).err(),
        Some(MessageParseError::InvalidCommand)
    );
    assert_eq!(
        parse_message(FramedLine::new("@tag=value    ")?).err(),
        Some(MessageParseError::InvalidCommand)
    );
    let fourteen = (0..14).map(|n| n.to_string()).collect::<Vec<_>>().join(" ");
    let fourteen_line = format!("NOTICE {fourteen} :last");
    assert!(parse_message(FramedLine::new(&fourteen_line)?)?.is_some());
    let fifteen = (0..15).map(|n| n.to_string()).collect::<Vec<_>>().join(" ");
    assert_eq!(
        parse_message(FramedLine::new(&format!("NOTICE {fifteen} :last"))?).err(),
        Some(MessageParseError::TooManyParameters)
    );

    assert_eq!(
        parse_client_tags(&"a".repeat(MAX_CLIENT_TAG_DATA_BYTES + 1)).err(),
        Some(TagError::RawSectionTooLong)
    );
    for raw in ["", "bad key", "bad=key=value;bad=other", "bad;;key"] {
        assert!(parse_client_tags(raw).is_err(), "{raw}");
    }
    let too_many = (0..=MAX_CLIENT_ONLY_TAGS)
        .map(|n| format!("+x{n}"))
        .collect::<Vec<_>>()
        .join(";");
    assert_eq!(
        parse_client_tags(&too_many).err(),
        Some(TagError::TooManyClientOnlyTags)
    );
    let over_total = (0..5)
        .map(|n| format!("+x{n}={}", "v".repeat(205)))
        .collect::<Vec<_>>()
        .join(";");
    assert_eq!(
        parse_client_tags(&over_total).err(),
        Some(TagError::ClientOnlyTotalTooLong)
    );
    assert_eq!(
        parse_client_tags(&format!(
            "label={}",
            "x".repeat(MAX_CORRELATION_TAG_BYTES + 1)
        ))
        .err(),
        Some(TagError::CorrelationValueTooLong)
    );
    assert_eq!(
        MessageTag::new("bad key", None).err(),
        Some(TagError::InvalidKey)
    );
    let tag = MessageTag::new("+client", Some("a;b c\\d\r\n"))?;
    assert!(tag.is_client_only());
    assert_eq!(
        render_tags(std::slice::from_ref(&tag))?,
        r"+client=a\:b\sc\\d\r\n"
    );
    let trailing_escape = parse_client_tags(r"key=tail\")?;
    assert_eq!(
        trailing_escape.first().ok_or_else(test_error)?.value(),
        Some("tail")
    );
    Ok(())
}

#[test]
fn websocket_covers_fragment_control_close_and_subprotocol_branches() -> Result<(), Box<dyn Error>>
{
    let key = [1, 2, 3, 4];

    let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
    assert_eq!(
        text.accept(frame(true, WebSocketOpcode::Binary, key, b"PING"))
            .err()
            .map(|close| close.code()),
        Some(1002)
    );

    let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
    assert_eq!(
        text.accept(frame(true, WebSocketOpcode::Continuation, key, b"x"))
            .err()
            .map(|close| close.code()),
        Some(1002)
    );

    let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
    let first = mask(b"part", key);
    assert!(
        text.accept(frame(false, WebSocketOpcode::Text, key, &first))?
            .is_none()
    );
    let second_data = mask(b"again", key);
    assert_eq!(
        text.accept(frame(true, WebSocketOpcode::Text, key, &second_data))
            .err()
            .map(|close| close.code()),
        Some(1002)
    );

    let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
    let first = mask(b"a", key);
    text.accept(frame(false, WebSocketOpcode::Text, key, &first))?;
    let middle = mask(b"b", key);
    assert!(
        text.accept(frame(false, WebSocketOpcode::Continuation, key, &middle))?
            .is_none()
    );
    let last = mask(b"c", key);
    let Some(WebSocketEvent::Message(message)) =
        text.accept(frame(true, WebSocketOpcode::Continuation, key, &last))?
    else {
        return Err(test_error().into());
    };
    assert_eq!(message.as_str(), "abc");

    let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
    let near_limit = vec![b'a'; 8_700];
    let first = mask(&near_limit, key);
    text.accept(frame(false, WebSocketOpcode::Text, key, &first))?;
    let excess = mask(b"xx", key);
    assert_eq!(
        text.accept(frame(true, WebSocketOpcode::Continuation, key, &excess))
            .err()
            .map(|close| close.code()),
        Some(1009)
    );

    let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
    for (opcode, expected) in [
        (WebSocketOpcode::Ping, WebSocketEvent::Ping(b"hi".to_vec())),
        (WebSocketOpcode::Pong, WebSocketEvent::Pong(b"hi".to_vec())),
    ] {
        let payload = mask(b"hi", key);
        assert_eq!(
            text.accept(frame(true, opcode, key, &payload))?,
            Some(expected)
        );
    }

    let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
    let payload = mask(b"hi", key);
    assert_eq!(
        text.accept(frame(false, WebSocketOpcode::Ping, key, &payload))
            .err()
            .map(|close| close.code()),
        Some(1002)
    );

    let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
    let payload = mask(&[0_u8; 126], key);
    assert_eq!(
        text.accept(frame(true, WebSocketOpcode::Ping, key, &payload))
            .err()
            .map(|close| close.code()),
        Some(1002)
    );

    for (close_payload, code) in [
        (Vec::new(), None),
        (
            [1000_u16.to_be_bytes().as_slice(), b"bye"].concat(),
            Some(1000),
        ),
    ] {
        let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
        let payload = mask(&close_payload, key);
        let Some(WebSocketEvent::Close { code: actual, .. }) =
            text.accept(frame(true, WebSocketOpcode::Close, key, &payload))?
        else {
            return Err(test_error().into());
        };
        assert_eq!(actual, code);
        let ping = mask(b"PING", key);
        assert_eq!(
            text.accept(frame(true, WebSocketOpcode::Text, key, &ping,))
                .err()
                .map(|close| close.code()),
            Some(1002)
        );
    }
    for close_payload in [
        vec![1],
        999_u16.to_be_bytes().to_vec(),
        [1000_u16.to_be_bytes().as_slice(), &[0xff]].concat(),
    ] {
        let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
        let payload = mask(&close_payload, key);
        assert!(
            text.accept(frame(true, WebSocketOpcode::Close, key, &payload))
                .is_err()
        );
    }

    let mut text = WebSocketWire::new(WebSocketSubprotocol::TextIrcv3)?;
    let newline = mask(b"bad\nline", key);
    assert_eq!(
        text.accept(frame(true, WebSocketOpcode::Text, key, &newline))
            .err()
            .map(|close| close.code()),
        Some(1002)
    );

    let mut binary = WebSocketWire::new(WebSocketSubprotocol::BinaryIrcv3)?;
    let payload = mask(b"PING", key);
    let Some(WebSocketEvent::Message(message)) =
        binary.accept(frame(true, WebSocketOpcode::Binary, key, &payload))?
    else {
        return Err(test_error().into());
    };
    assert_eq!(message.as_str(), "PING");
    Ok(())
}

#[test]
fn renderer_covers_registry_syntax_budgets_labels_and_batch_stack() -> Result<(), Box<dyn Error>> {
    for prefix in ["", "bad prefix", "bad\n"] {
        assert_eq!(
            WireMessage::new(prefix, "NOTICE", &[], None).err(),
            Some(RenderError::InvalidSyntax)
        );
    }
    for command in ["notice", "999", "NOPE"] {
        assert_eq!(
            WireMessage::new("server", command, &[], None).err(),
            Some(RenderError::UnknownRegistryValue)
        );
    }
    assert_eq!(
        WireMessage::new("server", "001", &[], Some("welcome")).err(),
        Some(RenderError::InapplicableReply)
    );
    let sixteen = vec!["x"; 16];
    assert_eq!(
        WireMessage::new("server", "NOTICE", &sixteen, None).err(),
        Some(RenderError::InvalidSyntax)
    );
    for middle in ["", ":bad", "bad value", "bad\r"] {
        assert_eq!(
            WireMessage::new("server", "NOTICE", &[middle], None).err(),
            Some(RenderError::InvalidSyntax)
        );
    }
    assert_eq!(
        WireMessage::new("server", "NOTICE", &[], Some("bad\n")).err(),
        Some(RenderError::InvalidSyntax)
    );
    assert_eq!(
        WireMessage::new("server", "BATCH", &["+raw", "labeled-response"], None).err(),
        Some(RenderError::InvalidBatch)
    );

    let advertised = CapabilityProfile::new(vec![
        CapabilitySpec::new("batch", None)?,
        CapabilitySpec::new("labeled-response", None)?,
        CapabilitySpec::new("message-tags", None)?,
        CapabilitySpec::new("standard-replies", None)?,
    ])?;
    let mut render_capabilities = CapabilityState::default();
    render_capabilities.ls(true, &advertised)?;
    assert!(matches!(
        render_capabilities.request(
            "batch labeled-response message-tags standard-replies",
            &advertised,
        )?,
        CapRequestReply::Ack(_)
    ));

    let mut message = WireMessage::new("server", "NOTICE", &[], None)?;
    assert_eq!(
        message.add_server_tag("+client", None),
        Err(RenderError::InvalidSyntax)
    );
    assert_eq!(
        message.add_client_only_tag(&CapabilityState::default(), "+client", None),
        Err(RenderError::CapabilityRequired)
    );
    assert_eq!(
        message.add_client_only_tag(&render_capabilities, "server", None),
        Err(RenderError::InvalidSyntax)
    );
    for key in ["", "bad key", "bad;key", "bad=key"] {
        assert_eq!(
            message.add_server_tag(key, None),
            Err(RenderError::InvalidSyntax)
        );
    }
    message.add_server_tag("tag", None)?;
    assert_eq!(
        message.add_server_tag("tag", None),
        Err(RenderError::InvalidSyntax)
    );
    assert_eq!(
        message.add_server_tag("label", Some(&"x".repeat(MAX_CORRELATION_TAG_BYTES + 1))),
        Err(RenderError::InvalidSyntax)
    );
    assert_eq!(
        message.add_server_tag("batch", Some("raw")),
        Err(RenderError::InvalidSyntax)
    );
    message.add_client_only_tag(&render_capabilities, "+empty", None)?;
    let measured = message.measure()?;
    let measured_bytes = measured.bytes();
    let mut budget = ExactBudget(measured_bytes);
    let rendered = measured.encode(&mut budget)?;
    assert_eq!(rendered.permit().0, rendered.as_bytes().len());
    assert!(std::str::from_utf8(rendered.as_bytes())?.starts_with("@tag;+empty "));

    assert_eq!(
        WireMessage::new(
            "server",
            "NOTICE",
            &[],
            Some(&"x".repeat(MAX_COMMAND_BYTES)),
        )
        .err(),
        Some(RenderError::LineBudget)
    );
    let mut server_tags = WireMessage::new("server", "NOTICE", &[], None)?;
    assert_eq!(
        server_tags.add_server_tag("tag", Some(&"x".repeat(4_095))),
        Err(RenderError::LineBudget)
    );
    let mut client_tags = WireMessage::new("server", "NOTICE", &[], None)?;
    assert_eq!(
        client_tags.add_client_only_tag(&render_capabilities, "+tag", Some(&"x".repeat(4_095)),),
        Err(RenderError::LineBudget)
    );

    let bad = SafeReplyDescription::new("bad")?;
    assert_eq!(
        standard_reply(
            &render_capabilities,
            "server",
            ReplyKind::Fail,
            "notice",
            PublicErrorCode::BADSTATE,
            &[],
            bad,
        )
        .err(),
        Some(RenderError::UnknownRegistryValue)
    );
    let updated_channel = ChannelName::parse("#known-secret")?;
    assert!(
        standard_reply(
            &render_capabilities,
            "server",
            ReplyKind::Note,
            "CHANCTL",
            PublicErrorCode::UPDATED,
            &[SafeReplyContext::Channel(&updated_channel)],
            SafeReplyDescription::new("Channel setting updated")?,
        )
        .is_ok()
    );
    assert_eq!(
        standard_reply(
            &render_capabilities,
            "server",
            ReplyKind::Fail,
            "PRIVMSG",
            PublicErrorCode::SECRETUNAVAILABLE,
            &[],
            bad,
        )
        .err(),
        Some(RenderError::InapplicableReply)
    );
    for (code, error) in [
        (PublicErrorCode::INVALIDARGUMENT, None),
        (PublicErrorCode::REGISTRATIONREQUIRED, None),
        (PublicErrorCode::SERVERBUSY, None),
        (
            PublicErrorCode::BADSTATE,
            Some(RenderError::InapplicableReply),
        ),
    ] {
        let reply = standard_reply(
            &render_capabilities,
            "server",
            ReplyKind::Fail,
            "*",
            code,
            &[],
            bad,
        );
        assert_eq!(reply.err(), error);
    }
    assert_eq!(
        standard_reply(
            &CapabilityState::default(),
            "server",
            ReplyKind::Note,
            "NOTICE",
            PublicErrorCode::BADSTATE,
            &[],
            SafeReplyDescription::new("ok")?,
        )
        .err(),
        Some(RenderError::CapabilityRequired)
    );
    assert_eq!(
        standard_reply(
            &render_capabilities,
            "server",
            ReplyKind::Note,
            "NOTICE",
            PublicErrorCode::BADSTATE,
            &[],
            SafeReplyDescription::new("ok")?,
        )
        .err(),
        Some(RenderError::InapplicableReply)
    );
    assert_eq!(
        standard_reply(
            &render_capabilities,
            "server",
            ReplyKind::Fail,
            "ACK",
            PublicErrorCode::BADSTATE,
            &[],
            bad,
        )
        .err(),
        Some(RenderError::InapplicableReply)
    );
    assert_eq!(
        standard_reply(
            &render_capabilities,
            "server",
            ReplyKind::Note,
            "CHANCTL",
            PublicErrorCode::UPDATED,
            &[],
            bad,
        )
        .err(),
        Some(RenderError::InapplicableReply)
    );
    assert_eq!(
        SafeReplyDescription::new(""),
        Err(RenderError::InvalidSyntax)
    );
    assert_eq!(
        SafeReplyDescription::new("bad\ntext"),
        Err(RenderError::InvalidSyntax)
    );
    const MAX_DESCRIPTION: &str = concat!(
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    );
    const OVERSIZED_DESCRIPTION: &str = concat!(
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "x",
    );
    assert!(SafeReplyDescription::new(MAX_DESCRIPTION).is_ok());
    assert_eq!(
        SafeReplyDescription::new(OVERSIZED_DESCRIPTION),
        Err(RenderError::InvalidSyntax)
    );

    let nickname = Nickname::parse("Alice")?;
    for count in [1, 12] {
        let unrelated = vec![SafeReplyContext::Nickname(&nickname); count];
        let refused = standard_reply(
            &render_capabilities,
            "server",
            ReplyKind::Fail,
            "NOTICE",
            PublicErrorCode::BADSTATE,
            &unrelated,
            SafeReplyDescription::new("bounded")?,
        );
        assert_eq!(refused.err(), Some(RenderError::InapplicableReply));
    }
    let channel = ChannelName::parse("#public")?;
    let typed_context = [SafeReplyContext::Channel(&channel)];
    let typed = standard_reply(
        &render_capabilities,
        "server",
        ReplyKind::Fail,
        "JOIN",
        PublicErrorCode::SERVERBUSY,
        &typed_context,
        SafeReplyDescription::new("Server is busy")?,
    )?;
    let typed_bytes = typed.measure()?.bytes();
    let mut typed_budget = ExactBudget(typed_bytes);
    let typed = typed.measure()?.encode(&mut typed_budget)?;
    assert!(std::str::from_utf8(typed.as_bytes())?.contains(" #public :Server is busy"));
    assert_eq!(
        numeric_reply("server", 999, "nick", &[], None).err(),
        Some(RenderError::UnknownRegistryValue)
    );
    assert_eq!(
        numeric_reply(
            "server",
            401,
            "nick",
            &["missing", "extra"],
            Some("No such nick"),
        )
        .err(),
        Some(RenderError::InapplicableReply)
    );
    assert_eq!(
        numeric_reply("server", 1, "nick", &[], None).err(),
        Some(RenderError::InapplicableReply)
    );
    assert!(numeric_reply("server", 1, "nick", &[], Some("welcome")).is_ok());
    assert!(numeric_reply("server", 417, "nick", &[], Some("Input line was too long")).is_ok());
    assert!(numeric_reply("server", 254, "nick", &["1"], Some("channels formed")).is_ok());
    assert_eq!(
        numeric_reply(
            "server",
            254,
            "nick",
            &["1", "unrelated"],
            Some("channels formed"),
        )
        .err(),
        Some(RenderError::InapplicableReply)
    );
    assert!(
        numeric_reply(
            "server",
            4,
            "nick",
            &["server", "version", "io", "io"],
            None
        )
        .is_ok()
    );
    assert!(
        numeric_reply(
            "server",
            900,
            "nick",
            &["nick!u-aaaaaaaaaa@h-aaaaaaaaaaaaaaaa.invalid", "account"],
            Some("You are now logged in"),
        )
        .is_ok()
    );
    assert_eq!(
        numeric_reply(
            "server",
            900,
            "nick",
            &["nick!u-aaaaaaaaaa@h-aaaaaaaaaaaaaaaa.invalid"],
            Some("You are now logged in"),
        )
        .err(),
        Some(RenderError::InapplicableReply)
    );
    assert!(
        numeric_reply(
            "server",
            903,
            "nick",
            &[],
            Some("SASL authentication successful")
        )
        .is_ok()
    );
    assert_eq!(
        numeric_reply(
            "server",
            908,
            "nick",
            &["PLAIN"],
            Some("are available SASL mechanisms"),
        )
        .err(),
        Some(RenderError::InapplicableReply)
    );

    let network = NetworkId::from_bytes([0_u8; 32]);
    for display in ["", "bad name"] {
        assert_eq!(
            isupport_messages("server", "nick", display, &network).err(),
            Some(RenderError::InvalidSyntax)
        );
    }
    Ok(())
}

#[test]
fn registration_covers_cap_pass_generation_close_and_keepalive_paths() -> Result<(), Box<dyn Error>>
{
    assert_eq!(
        RegistrationState::new(u64::MAX, AccessTokenPolicy::IgnoreCompatibilityPass).err(),
        Some(RegistrationError::Overflow)
    );
    let advertised = registration_capabilities()?;

    let mut negotiation = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    assert!(matches!(
        negotiation.message(parsed("PING :hello")?, 1, &advertised)?.as_slice(),
        [RegistrationAction::Pong(value)] if value == "hello"
    ));
    assert!(matches!(
        negotiation
            .message(parsed("PRIVMSG x :bad")?, 2, &advertised)?
            .as_slice(),
        [RegistrationAction::NotRegistered]
    ));
    for line in [
        "CAP",
        "CAP LS 302 extra",
        "CAP LS :bad",
        "CAP REQ",
        "CAP REQ extra :batch",
        "CAP WHAT",
    ] {
        assert!(
            negotiation.message(parsed(line)?, 3, &advertised).is_err(),
            "{line}"
        );
    }
    assert!(matches!(
        negotiation
            .message(parsed("CAP LS 302")?, 4, &advertised)?
            .as_slice(),
        [RegistrationAction::CapabilityLs { .. }]
    ));
    assert!(matches!(
        negotiation
            .message(parsed("CAP REQ :sasl")?, 5, &advertised)?
            .as_slice(),
        [RegistrationAction::CapabilityRequest(CapRequestReply::Ack(
            _
        ))]
    ));
    assert!(matches!(
        negotiation
            .message(parsed("CAP REQ :message-tags batch")?, 7, &advertised)?
            .as_slice(),
        [RegistrationAction::CapabilityRequest(CapRequestReply::Ack(
            _
        ))]
    ));
    assert!(matches!(
        negotiation.message(parsed("CAP LIST")?, 7, &advertised)?.as_slice(),
        [RegistrationAction::CapabilityList { tokens }]
            if tokens.contains(&"batch".to_owned())
    ));
    assert!(
        negotiation
            .message(parsed("CAP END")?, 8, &advertised)?
            .is_empty()
    );
    assert!(
        negotiation
            .message(parsed("CAP END")?, 9, &advertised)
            .is_err()
    );

    let mut state = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    let too_long = parsed(&format!("PASS :{}", "x".repeat(257)))?;
    assert!(state.message(too_long, 1, &advertised).is_err());
    let mut repeat = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    assert!(
        repeat
            .message(parsed("PASS secret")?, 1, &advertised)?
            .is_empty()
    );
    assert!(matches!(
        repeat
            .message(parsed("PASS again")?, 2, &advertised)?
            .as_slice(),
        [RegistrationAction::AlreadyRegistered]
    ));

    let token = URL_SAFE_NO_PAD.encode([7_u8; 32]);
    let mut required = RegistrationState::new(0, AccessTokenPolicy::RequireConfiguredToken)?;
    let actions = required.message(parsed(&format!("PASS {token}"))?, 2, &advertised)?;
    let token_generation = token_generation(&actions)?;
    assert!(
        required
            .event(
                RegistrationEvent::AccessTokenChecked {
                    generation: token_generation + 1,
                    accepted: true
                },
                2
            )?
            .is_empty()
    );
    let close = required.event(
        RegistrationEvent::AccessTokenChecked {
            generation: token_generation,
            accepted: false,
        },
        2,
    )?;
    assert!(matches!(
        close.as_slice(),
        [RegistrationAction::Close(ConnectionEnd::WrongAccessToken)]
    ));

    let mut fields = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    for (requested, shown) in [
        ("bad,nick".to_owned(), "bad,nick".to_owned()),
        ("x".repeat(33), "x".repeat(32)),
        (format!("{}\u{e9}", "x".repeat(31)), "x".repeat(31)),
        (":two words".to_owned(), "*".to_owned()),
    ] {
        let actions = fields.message(parsed(&format!("NICK {requested}"))?, 1, &advertised)?;
        assert!(
            matches!(actions.as_slice(), [RegistrationAction::NicknameErroneous(name)] if *name == shown),
            "{requested}"
        );
    }
    assert_eq!(
        fields
            .message(parsed("USER only two :real")?, 2, &advertised)
            .err(),
        Some(RegistrationError::Grammar(
            RegistrationGrammarError::NeedMoreParameters
        ))
    );
    assert_eq!(
        fields
            .message(parsed("USER user 0 * :\u{4e2d}\u{ad}")?, 2, &advertised)
            .err(),
        Some(RegistrationError::Grammar(
            RegistrationGrammarError::InvalidArgument
        )),
        "no display name can be prepared from it"
    );
    assert_eq!(
        fields
            .message(
                parsed(&format!("USER user 0 * :{}", "x".repeat(65)))?,
                3,
                &advertised
            )
            .err(),
        Some(RegistrationError::Grammar(
            RegistrationGrammarError::InputTooLong
        ))
    );
    assert!(
        fields
            .message(parsed("USER user 0 * :Real\u{7} Name")?, 4, &advertised)?
            .is_empty()
    );
    assert!(matches!(
        fields
            .message(parsed("USER user 0 * :again")?, 5, &advertised)?
            .as_slice(),
        [RegistrationAction::AlreadyRegistered]
    ));
    assert!(matches!(
        fields
            .message(parsed("PASS too-late")?, 6, &advertised)?
            .as_slice(),
        [RegistrationAction::AlreadyRegistered]
    ));
    let first = reserve_generation(&fields.message(parsed("NICK First")?, 7, &advertised)?)?;
    let second = reserve_generation(&fields.message(parsed("NICK Second")?, 8, &advertised)?)?;
    assert!(matches!(
        fields
            .event(
                RegistrationEvent::NicknameReserved {
                    generation: first,
                    accepted: true
                },
                8
            )?
            .as_slice(),
        [RegistrationAction::ReleaseNickname { generation }] if *generation == first
    ));
    assert!(matches!(
        fields
            .event(
                RegistrationEvent::NicknameReserved {
                    generation: second,
                    accepted: false
                },
                8
            )?
            .as_slice(),
        [RegistrationAction::NicknameInUse(nickname)] if nickname == "Second"
    ));
    let third = reserve_generation(&fields.message(parsed("NICK Third")?, 9, &advertised)?)?;
    let commit = commit_generation(&fields.event(
        RegistrationEvent::NicknameReserved {
            generation: third,
            accepted: true,
        },
        9,
    )?)?;
    assert!(
        fields
            .event(
                RegistrationEvent::RegistrationCommitted {
                    generation: commit + 1,
                    outcome: RegistrationOutcome::Registered,
                },
                9
            )?
            .is_empty()
    );
    assert!(matches!(
        fields
            .event(
                RegistrationEvent::RegistrationCommitted {
                    generation: commit,
                    outcome: RegistrationOutcome::Refused,
                },
                9
            )?
            .as_slice(),
        [
            RegistrationAction::ReleaseNickname { generation },
            RegistrationAction::Close(ConnectionEnd::RegistrationRefused)
        ] if *generation == third
    ));

    let mut registered = complete_registration(&advertised, true)?;
    assert_eq!(registered.phase(), RegistrationPhase::Registered);
    for late in ["PASS late", "USER sam 0 * :late", "AUTHENTICATE *"] {
        assert!(
            matches!(
                registered
                    .message(parsed(late)?, 10, &advertised)?
                    .as_slice(),
                [RegistrationAction::AlreadyRegistered]
            ),
            "{late}"
        );
    }
    assert!(matches!(
        registered.message(parsed("PING :value")?, 11, &advertised)?.as_slice(),
        [RegistrationAction::Pong(value)] if value == "value"
    ));
    assert!(matches!(
        registered
            .message(parsed("NOTICE x :ok")?, 12, &advertised)?
            .as_slice(),
        [RegistrationAction::ForwardRegisteredCommand(command)]
            if command.kind()
                == agenc_relay_client_wire::RegisteredCommandKind::Public(
                    agenc_relay_client_wire::PostRegistrationCommandKind::Notice
                )
                && command.message().command() == "NOTICE"
    ));
    assert!(
        registered
            .tick(12 + KEEPALIVE_IDLE_MILLIS - 1, None)?
            .is_empty()
    );
    assert_eq!(
        registered
            .tick(12 + KEEPALIVE_IDLE_MILLIS, Some("short"))
            .err(),
        Some(RegistrationError::InvalidRegistrationField)
    );
    let ping_at = 12 + KEEPALIVE_IDLE_MILLIS;
    let ping_token = "ABCDEFGHIJKLMNOPQRSTUV";
    assert!(matches!(
        registered.tick(ping_at, Some(ping_token))?.as_slice(),
        [RegistrationAction::Ping(value)] if value == ping_token
    ));
    registered.message(parsed("PONG wrong")?, ping_at + 1, &advertised)?;
    assert!(
        registered
            .tick(ping_at + KEEPALIVE_PONG_MILLIS - 1, None)?
            .is_empty()
    );
    assert!(matches!(
        registered
            .tick(ping_at + KEEPALIVE_PONG_MILLIS, None)?
            .as_slice(),
        [RegistrationAction::Close(ConnectionEnd::PingTimeout)]
    ));
    assert!(
        registered
            .message(
                parsed("QUIT :again")?,
                ping_at + KEEPALIVE_PONG_MILLIS + 1,
                &advertised
            )?
            .is_empty()
    );
    registered.event(
        RegistrationEvent::TransportClosed,
        ping_at + KEEPALIVE_PONG_MILLIS + 1,
    )?;
    assert_eq!(registered.phase(), RegistrationPhase::Closed);

    let mut pong = complete_registration(&advertised, false)?;
    let now = 20 + KEEPALIVE_IDLE_MILLIS;
    pong.tick(now, Some(ping_token))?;
    pong.message(parsed(&format!("PONG {ping_token}"))?, now + 1, &advertised)?;
    assert!(pong.tick(now + KEEPALIVE_PONG_MILLIS, None)?.is_empty());
    assert_eq!(
        pong.message(
            parsed(&format!("QUIT :{}", "q".repeat(300)))?,
            now + 2,
            &advertised
        )
        .err(),
        Some(RegistrationError::Grammar(
            RegistrationGrammarError::InputTooLong
        ))
    );
    assert!(matches!(
        pong.message(
            parsed(&format!("QUIT :{}", "q".repeat(256)))?,
            now + 3,
            &advertised
        )?
        .as_slice(),
        [RegistrationAction::Close(ConnectionEnd::Quit(reason))] if reason.len() == 256
    ));
    Ok(())
}

#[test]
fn remaining_short_circuit_alternatives_are_observable() -> Result<(), Box<dyn Error>> {
    let advertised = registration_capabilities()?;
    let mut negotiating = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    assert!(negotiating.tick(1, None)?.is_empty());

    let token = URL_SAFE_NO_PAD.encode([9_u8; 32]);
    let mut required = RegistrationState::new(0, AccessTokenPolicy::RequireConfiguredToken)?;
    let actions = required.message(parsed(&format!("PASS {token}"))?, 1, &advertised)?;
    let generation = token_generation(&actions)?;
    assert!(
        required
            .event(
                RegistrationEvent::AccessTokenChecked {
                    generation,
                    accepted: true,
                },
                1
            )?
            .is_empty()
    );

    assert_eq!(
        standard_reply(
            &CapabilityState::default(),
            "server",
            ReplyKind::Fail,
            "",
            PublicErrorCode::BADSTATE,
            &[],
            SafeReplyDescription::new("bad")?,
        )
        .err(),
        Some(RenderError::UnknownRegistryValue)
    );
    Ok(())
}

fn parsed(line: &str) -> Result<agenc_relay_client_wire::ParsedMessage, Box<dyn Error>> {
    parse_message(FramedLine::new(line)?)?
        .ok_or_else(|| io::Error::other("missing parsed message").into())
}

fn frame<'a>(
    fin: bool,
    opcode: WebSocketOpcode,
    mask: [u8; 4],
    payload: &'a [u8],
) -> ClientWebSocketFrame<'a> {
    ClientWebSocketFrame {
        fin,
        opcode,
        mask,
        payload,
    }
}

fn mask(payload: &[u8], key: [u8; 4]) -> Vec<u8> {
    payload
        .iter()
        .enumerate()
        .map(|(position, byte)| {
            let mask_byte = key.get(position % key.len()).copied().unwrap_or_default();
            *byte ^ mask_byte
        })
        .collect()
}

fn registration_capabilities() -> Result<CapabilityProfile, Box<dyn Error>> {
    Ok(CapabilityProfile::new(vec![
        CapabilitySpec::new("cap-notify", None)?,
        CapabilitySpec::new("message-tags", None)?,
        CapabilitySpec::new("batch", None)?,
        CapabilitySpec::new("sasl", Some("AGENC-PASSWORD"))?,
    ])?)
}

fn complete_registration(
    advertised: &CapabilityProfile,
    negotiates: bool,
) -> Result<RegistrationState, Box<dyn Error>> {
    let mut state = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
    if negotiates {
        state.message(parsed("CAP LS 302")?, 1, advertised)?;
        state.message(parsed("CAP REQ :message-tags")?, 2, advertised)?;
    }
    let reserve = reserve_generation(&state.message(parsed("NICK Alice")?, 3, advertised)?)?;
    state.message(parsed("USER user 0 * :Real Name")?, 4, advertised)?;
    let actions = state.event(
        RegistrationEvent::NicknameReserved {
            generation: reserve,
            accepted: true,
        },
        4,
    )?;
    if negotiates {
        assert!(actions.is_empty());
        let actions = state.message(parsed("CAP END")?, 5, advertised)?;
        let commit = commit_generation(&actions)?;
        state.event(
            RegistrationEvent::RegistrationCommitted {
                generation: commit,
                outcome: RegistrationOutcome::Registered,
            },
            5,
        )?;
    } else {
        let commit = commit_generation(&actions)?;
        state.event(
            RegistrationEvent::RegistrationCommitted {
                generation: commit,
                outcome: RegistrationOutcome::Registered,
            },
            4,
        )?;
    }
    Ok(state)
}

fn reserve_generation(actions: &[RegistrationAction]) -> Result<u64, io::Error> {
    let Some(generation) = actions.iter().find_map(|action| match action {
        RegistrationAction::ReserveNickname { generation, .. }
        | RegistrationAction::ReplaceNickname { generation, .. } => Some(*generation),
        _ => None,
    }) else {
        return Err(io::Error::other("missing nickname reservation"));
    };
    Ok(generation)
}

fn token_generation(actions: &[RegistrationAction]) -> Result<u64, io::Error> {
    let Some(RegistrationAction::CheckAccessToken { generation, token }) = actions.first() else {
        return Err(io::Error::other("missing access-token check"));
    };
    assert_eq!(token.expose().len(), 32);
    Ok(*generation)
}

fn commit_generation(actions: &[RegistrationAction]) -> Result<u64, io::Error> {
    let Some(RegistrationAction::CommitRegistration { generation, .. }) = actions.first() else {
        return Err(io::Error::other("missing registration commit"));
    };
    Ok(*generation)
}

fn test_error() -> io::Error {
    io::Error::other("test fixture shape mismatch")
}
