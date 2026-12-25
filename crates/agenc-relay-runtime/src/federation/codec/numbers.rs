//! The numbers that stand for the values of an enumeration on a link. All of them come from the
//! registry.

use agenc_relay_domain::federation::{InviteRemovalKind, SessionHideKind};
use agenc_relay_domain::{HistoryPolicy, MessageKind, PersistencePolicy, Role, Visibility};
use agenc_relay_federation_wire::access::unsigned_u16;
use agenc_relay_federation_wire::{CodecError, SchemaObject, WireValue};
use agenc_relay_types::{
    ChannelMode, FederationHistoryPolicy, FederationMaskKind, FederationMessageKind,
    FederationPersistence, FederationRoleLevel, FederationVisibility, LoginMechanism, LoginOutcome,
    ModeDirection, Presence, PrincipalKind, TargetKind,
};

/// A value with a number in the registry.
pub(crate) trait Registered: Copy {
    fn number(self) -> u16;
    fn of_number(number: u16) -> Option<Self>;
}

/// The field that holds the number of this value.
pub(crate) fn number(value: impl Registered) -> WireValue {
    WireValue::Unsigned(u64::from(value.number()))
}

/// Reads the value from the field that holds its number.
pub(crate) fn numbered<T: Registered>(object: &SchemaObject, name: &str) -> Result<T, CodecError> {
    T::of_number(unsigned_u16(object, name)?).ok_or(CodecError::UnknownDiscriminant)
}

/// An enumeration of the registry itself.
macro_rules! registry {
    ($($value:ident),+ $(,)?) => {
        $(impl Registered for $value {
            fn number(self) -> u16 {
                self.wire_value()
            }

            fn of_number(number: u16) -> Option<Self> {
                Self::from_wire(number).ok()
            }
        })+
    };
}

registry!(
    ChannelMode,
    FederationMaskKind,
    InviteRemovalKind,
    LoginMechanism,
    LoginOutcome,
    ModeDirection,
    Presence,
    PrincipalKind,
    SessionHideKind,
    TargetKind,
);

/// An enumeration of the relay, and which entries of the registry its values are.
macro_rules! entries {
    ($value:ident in $registry:ident: $($variant:ident = $entry:ident),+ $(,)?) => {
        impl Registered for $value {
            fn number(self) -> u16 {
                match self {
                    $(Self::$variant => $registry::$entry.wire_value(),)+
                }
            }

            fn of_number(number: u16) -> Option<Self> {
                $registry::from_wire(number).ok().map(|entry| match entry {
                    $($registry::$entry => Self::$variant,)+
                })
            }
        }
    };
}

entries!(HistoryPolicy in FederationHistoryPolicy:
    Off = HistoryOff,
    OneHour = HistoryOneHour,
    TwentyFourHours = HistoryTwentyFourHours,
    SevenDays = HistorySevenDays,
);
entries!(MessageKind in FederationMessageKind:
    Privmsg = Privmsg,
    Notice = Notice,
    Tagmsg = Tagmsg,
);
entries!(PersistencePolicy in FederationPersistence:
    Ephemeral = Ephemeral,
    Registered = Registered,
);
entries!(Role in FederationRoleLevel:
    Member = Member,
    Voice = Voice,
    HalfOperator = Halfop,
    Operator = Operator,
    Administrator = Admin,
    Owner = Owner,
);
entries!(Visibility in FederationVisibility:
    Listed = Listed,
    Unlisted = Unlisted,
    Secret = Secret,
);

#[cfg(test)]
mod tests {
    use super::*;

    /// Two relays with the same mistake would understand each other.
    #[test]
    fn the_values_have_the_numbers_of_the_document() {
        let histories = [
            HistoryPolicy::Off,
            HistoryPolicy::OneHour,
            HistoryPolicy::TwentyFourHours,
            HistoryPolicy::SevenDays,
        ];
        assert_eq!(histories.map(Registered::number), [0, 1, 2, 3]);
        let kinds = [
            MessageKind::Privmsg,
            MessageKind::Notice,
            MessageKind::Tagmsg,
        ];
        assert_eq!(kinds.map(Registered::number), [1, 2, 3]);
        let persistence = [PersistencePolicy::Ephemeral, PersistencePolicy::Registered];
        assert_eq!(persistence.map(Registered::number), [1, 2]);
        let roles = [
            Role::Member,
            Role::Voice,
            Role::HalfOperator,
            Role::Operator,
            Role::Administrator,
            Role::Owner,
        ];
        assert_eq!(roles.map(Registered::number), [0, 1, 2, 3, 4, 5]);
        let visibility = [Visibility::Listed, Visibility::Unlisted, Visibility::Secret];
        assert_eq!(visibility.map(Registered::number), [1, 2, 3]);
    }
}
