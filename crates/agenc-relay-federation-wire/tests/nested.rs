#![forbid(unsafe_code)]
//! A field that holds another structure has room for the largest one, and no more.

use agenc_relay_federation_wire::{FieldKind, schema_by_name};

/// A structure, its field, and what the field can hold.
const HOLDERS: [(&str, &str, &[&str]); 5] = [
    ("FederationActorView", "source", &["FederationSourceView"]),
    (
        "FederationInviteEventView",
        "local_invite_projection",
        &["FederationInviteProjection"],
    ),
    (
        "FederationProjectedModeChange",
        "argument",
        &["FederationTypedMask", "FederationMembershipView"],
    ),
    (
        "FederationProjectionValue",
        "value",
        &[
            "FederationAccountProjection",
            "FederationChannelDetail",
            "FederationInviteProjection",
            "FederationMembership",
            "FederationSessionProjection",
        ],
    ),
    (
        "FederationSessionEventView",
        "home_session_projection",
        &["FederationSessionProjection"],
    ),
];

/// The length of the longest encoding of a structure.
fn longest(schema: &str) -> Option<usize> {
    let fields = schema_by_name(schema)?.fields.iter();
    let lengths = fields.map(|field| {
        Some(match field.kind {
            FieldKind::Uint8 => 1,
            FieldKind::Uint16 | FieldKind::Enumeration { .. } => 2,
            FieldKind::Uint24 => 3,
            FieldKind::Uint32 => 4,
            FieldKind::Uint64 => 8,
            FieldKind::FixedOpaque { length } => length,
            FieldKind::VariableOpaque { maximum, width, .. } => width.bytes() + maximum,
            FieldKind::Structure { schema } => longest(schema)?,
            FieldKind::Vector {
                schema,
                maximum,
                width,
                ..
            } => width.bytes() + maximum * longest(schema)?,
        })
    });
    lengths.sum()
}

#[test]
fn a_field_has_room_for_the_largest_structure_that_it_holds() {
    for (holder, name, held) in HOLDERS {
        let schema = schema_by_name(holder);
        let field = schema.and_then(|schema| schema.fields.iter().find(|field| field.name == name));
        let limit = field.map(|field| match field.kind {
            FieldKind::VariableOpaque { maximum, .. } => Some(maximum),
            _ => None,
        });
        let lengths: Option<Vec<usize>> = held.iter().map(|schema| longest(schema)).collect();
        let largest = lengths.and_then(|lengths| lengths.into_iter().max());
        assert!(largest.is_some(), "{holder}");
        assert_eq!(limit, Some(largest), "{holder}.{name}");
    }
}
