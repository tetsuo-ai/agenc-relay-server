//! Logins and new accounts between their two messages.
//!
//! What an exchange needs is kept for a minute and used once. It is lost when the relay stops:
//! the client then starts again.

use std::collections::{BTreeMap, VecDeque};

use agenc_relay_conversations::limits::LOGIN_CHALLENGE_SECONDS;
use agenc_relay_conversations::login::ChannelBinding;
use agenc_relay_types::{MonotonicTick, TransactionId};

use super::creation::NewLogin;
use super::device::DeviceChallenge;
use super::password::PasswordChallenge;

/// How long a client may take for its second message, a device or not.
const EXCHANGE_MILLIS: u64 = LOGIN_CHALLENGE_SECONDS * 1_000;
/// Exchanges that may begin within this time. With a further one the oldest ends.
const MAX_EXCHANGES: usize = 8_192;

/// What names an exchange in the second message.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum ExchangeId {
    /// The transaction that the relay chose. The second message repeats it.
    Transaction(TransactionId),
    /// The connection of a device. A device has at most one login on it.
    Connection(ChannelBinding),
}

/// What the relay remembers until the second message.
pub(super) enum Exchange {
    /// A login with a password.
    Password(Box<PasswordChallenge>),
    /// A new account.
    Creation(Box<NewLogin>),
    /// A login of a device.
    Device(Box<DeviceChallenge>),
}

/// All open exchanges.
#[derive(Default)]
pub(super) struct Exchanges {
    open: BTreeMap<ExchangeId, (MonotonicTick, Exchange)>,
    /// Every exchange that was opened, the oldest first. Finished ones stay until their turn.
    order: VecDeque<(MonotonicTick, ExchangeId)>,
}

impl Exchanges {
    /// Opens an exchange. Another one with the same name ends.
    pub(super) fn open(&mut self, id: ExchangeId, exchange: Exchange, now: MonotonicTick) {
        while let Some((opened, oldest)) = self.order.front().copied()
            && (self.order.len() >= MAX_EXCHANGES || is_over(opened, now))
        {
            self.order.pop_front();
            if self.open.get(&oldest).is_some_and(|(at, _)| *at == opened) {
                self.open.remove(&oldest);
            }
        }
        self.order.push_back((now, id));
        self.open.insert(id, (now, exchange));
    }

    /// Ends an exchange and returns what was remembered of it.
    pub(super) fn close(&mut self, id: ExchangeId, now: MonotonicTick) -> Option<Exchange> {
        let (opened, exchange) = self.open.remove(&id)?;
        (!is_over(opened, now)).then_some(exchange)
    }
}

fn is_over(opened: MonotonicTick, now: MonotonicTick) -> bool {
    now.get().saturating_sub(opened.get()) >= EXCHANGE_MILLIS
}

#[cfg(test)]
mod tests {
    use agenc_relay_conversations::identity::DeviceId;
    use agenc_relay_conversations::login::{DeviceLoginChallenge, DeviceLoginStart};
    use agenc_relay_types::{AccountId, AccountRandomId, NetworkId, RecoveryEpoch, ServerId};

    use super::*;

    fn exchange(number: u8) -> Exchange {
        Exchange::Device(Box::new(DeviceChallenge {
            start: DeviceLoginStart::new(
                NetworkId::from_bytes([1; 32]),
                AccountId::from_random(AccountRandomId::from_bytes([2; 16])),
                DeviceId::from_bytes([number; 16]),
            ),
            challenge: DeviceLoginChallenge {
                server: ServerId::from_bytes([3; 16]),
                recovery_epoch: RecoveryEpoch::from_bytes([4; 16]),
                time: 5,
                challenge: [6; 32],
            },
            channel_binding: [number; 32],
        }))
    }

    fn id(number: usize) -> ExchangeId {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&number.to_be_bytes());
        ExchangeId::Connection(bytes)
    }

    fn close(exchanges: &mut Exchanges, id: ExchangeId, now: u64) -> Option<u8> {
        match exchanges.close(id, MonotonicTick::from_ticks(now))? {
            Exchange::Device(device) => Some(device.channel_binding[0]),
            Exchange::Password(_) | Exchange::Creation(_) => None,
        }
    }

    #[test]
    fn an_exchange_is_used_once_and_within_a_minute() {
        let mut exchanges = Exchanges::default();
        let start = MonotonicTick::from_ticks(1_000);
        exchanges.open(id(1), exchange(1), start);
        exchanges.open(id(2), exchange(2), start);
        assert_eq!(close(&mut exchanges, id(1), 60_999), Some(1));
        assert_eq!(close(&mut exchanges, id(1), 60_999), None);
        assert_eq!(close(&mut exchanges, id(2), 61_000), None);
    }

    #[test]
    fn a_new_exchange_replaces_the_one_with_its_name() {
        let mut exchanges = Exchanges::default();
        exchanges.open(id(1), exchange(1), MonotonicTick::from_ticks(0));
        exchanges.open(id(1), exchange(2), MonotonicTick::from_ticks(30_000));
        // The end of the first one does not end the second.
        exchanges.open(id(2), exchange(3), MonotonicTick::from_ticks(60_000));
        assert_eq!(close(&mut exchanges, id(1), 60_000), Some(2));
    }

    #[test]
    fn only_the_newest_exchanges_stay() {
        let mut exchanges = Exchanges::default();
        for number in 0..=MAX_EXCHANGES {
            exchanges.open(id(number), exchange(1), MonotonicTick::from_ticks(0));
        }
        assert_eq!(exchanges.open.len(), MAX_EXCHANGES);
        assert_eq!(close(&mut exchanges, id(0), 0), None);
        assert_eq!(close(&mut exchanges, id(1), 0), Some(1));
        // Rows of ended exchanges go as well.
        exchanges.open(id(0), exchange(1), MonotonicTick::from_ticks(60_000));
        assert_eq!((exchanges.open.len(), exchanges.order.len()), (1, 1));
    }
}
