//! What a client may ask for in a certain time (section 11.5).

use std::collections::BTreeMap;

use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::limits::{
    ACCOUNT_UNITS, ACCOUNT_UNITS_PER_SECOND, GUEST_UNITS, GUEST_UNITS_PER_SECOND,
    MEMBER_COMMIT_SECONDS, MEMBER_COMMITS, ONE_TIME_CLAIMS_PER_HOUR,
};
use agenc_relay_conversations::service::Failure;
use agenc_relay_types::{AccountId, MonotonicTick, UserId};

/// What is limited.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Budget {
    /// The units of an account.
    Account(AccountId),
    /// The units of a session without an account.
    Session(UserId),
    /// Claims that get one-time key packages of an account.
    Claims(AccountId),
    /// Commits of an account that is not an admin, in one conversation.
    Commits(AccountId, ConversationId),
}

impl Budget {
    /// The most that it can hold, and after how many milliseconds it gets one more.
    const fn rate(self) -> (usize, u64) {
        match self {
            Self::Account(_) => (ACCOUNT_UNITS, 1_000 / ACCOUNT_UNITS_PER_SECOND as u64),
            Self::Session(_) => (GUEST_UNITS, 1_000 / GUEST_UNITS_PER_SECOND as u64),
            Self::Claims(_) => (
                ONE_TIME_CLAIMS_PER_HOUR,
                60 * 60 * 1_000 / ONE_TIME_CLAIMS_PER_HOUR as u64,
            ),
            Self::Commits(..) => (MEMBER_COMMITS, MEMBER_COMMIT_SECONDS * 1_000),
        }
    }
}

/// What is missing in a budget.
#[derive(Clone, Copy)]
struct Used {
    amount: u64,
    /// Since when the next one is on its way.
    since: MonotonicTick,
}

/// The budgets that are not full.
#[derive(Default)]
pub(super) struct Budgets {
    used: BTreeMap<Budget, Used>,
    /// With how many of them the full ones are looked for.
    ceiling: usize,
}

impl Budgets {
    const MIN_CEILING: usize = 1_024;

    /// Whether a budget holds so much. Otherwise the answer says when it will.
    pub(super) fn check(
        &mut self,
        now: MonotonicTick,
        budget: Budget,
        amount: usize,
    ) -> Result<(), Failure> {
        let Some(used) = self.used.get_mut(&budget) else {
            return Ok(());
        };
        let (most, step) = budget.rate();
        used.refill(step, now);
        let missing = (used.amount + count(amount)).saturating_sub(count(most));
        let since = now.get().saturating_sub(used.since.get());
        busy(missing.saturating_mul(step).saturating_sub(since))
    }

    /// Takes so much from a budget if it holds that.
    pub(super) fn take(
        &mut self,
        now: MonotonicTick,
        budget: Budget,
        amount: usize,
    ) -> Result<(), Failure> {
        self.check(now, budget, amount)?;
        self.charge(now, budget, amount);
        Ok(())
    }

    /// Takes so much from a budget. It can then be below zero.
    pub(super) fn charge(&mut self, now: MonotonicTick, budget: Budget, amount: usize) {
        if self.used.len() >= self.ceiling.max(Self::MIN_CEILING) {
            self.used.retain(|budget, used| {
                used.refill(budget.rate().1, now);
                used.amount > 0
            });
            self.ceiling = self.used.len() * 2;
        }
        let full = Used {
            amount: 0,
            since: now,
        };
        let used = self.used.entry(budget).or_insert(full);
        used.refill(budget.rate().1, now);
        used.amount += count(amount);
    }
}

impl Used {
    fn refill(&mut self, step: u64, now: MonotonicTick) {
        let steps = now.get().saturating_sub(self.since.get()) / step;
        self.amount = self.amount.saturating_sub(steps);
        self.since = if self.amount == 0 {
            now
        } else {
            MonotonicTick::from_ticks(self.since.get() + steps * step)
        };
    }
}

/// The answer to a client that has to wait for so many milliseconds.
pub(super) fn busy(milliseconds: u64) -> Result<(), Failure> {
    if milliseconds == 0 {
        return Ok(());
    }
    Err(Failure::Busy {
        retry_after: u32::try_from(milliseconds).unwrap_or(u32::MAX),
    })
}

fn count(amount: usize) -> u64 {
    u64::try_from(amount).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: Budget = Budget::Account(AccountId::from_random(
        agenc_relay_types::AccountRandomId::from_bytes([1; 16]),
    ));

    fn at(milliseconds: u64) -> MonotonicTick {
        MonotonicTick::from_ticks(milliseconds)
    }

    #[test]
    fn a_budget_refills_steadily_and_says_how_long_to_wait() {
        let mut budgets = Budgets::default();
        assert_eq!(budgets.check(at(5), ACCOUNT, ACCOUNT_UNITS), Ok(()));
        budgets.charge(at(5), ACCOUNT, ACCOUNT_UNITS);
        for (now, amount, wait) in [
            (5, 1, 50),
            (5, 20, 1_000),
            (30, 1, 25),
            (54, 1, 1),
            (55, 2, 50),
            (1_004, 20, 1),
        ] {
            let expected = Err(Failure::Busy { retry_after: wait });
            assert_eq!(budgets.check(at(now), ACCOUNT, amount), expected);
        }
        assert_eq!(budgets.check(at(1_005), ACCOUNT, 20), Ok(()));
        // Nobody else pays for it.
        let session = Budget::Session(UserId::from_bytes([1; 16]));
        assert_eq!(budgets.check(at(5), session, GUEST_UNITS), Ok(()));
        assert!(budgets.check(at(5), session, 1).is_ok());
    }

    #[test]
    fn a_budget_can_be_overdrawn_and_is_then_paid_back() {
        let mut budgets = Budgets::default();
        budgets.charge(at(0), ACCOUNT, ACCOUNT_UNITS - 1);
        assert_eq!(budgets.check(at(0), ACCOUNT, 1), Ok(()));
        budgets.charge(at(0), ACCOUNT, 20);
        let wait = Err(Failure::Busy { retry_after: 1_000 });
        assert_eq!(budgets.check(at(0), ACCOUNT, 1), wait);
        assert_eq!(budgets.check(at(1_000), ACCOUNT, 1), Ok(()));
    }

    #[test]
    fn a_budget_never_holds_more_than_its_most() {
        let mut budgets = Budgets::default();
        budgets.charge(at(0), ACCOUNT, 1);
        let now = at(1_000_000);
        assert_eq!(budgets.check(now, ACCOUNT, ACCOUNT_UNITS), Ok(()));
        budgets.charge(now, ACCOUNT, ACCOUNT_UNITS);
        let wait = Err(Failure::Busy { retry_after: 50 });
        assert_eq!(budgets.check(now, ACCOUNT, 1), wait);
    }

    #[test]
    fn full_budgets_are_forgotten() {
        let mut budgets = Budgets::default();
        let session = |number: usize| {
            let mut bytes = [0; 16];
            bytes[..8].copy_from_slice(&number.to_be_bytes());
            Budget::Session(UserId::from_bytes(bytes))
        };
        for number in 0..Budgets::MIN_CEILING {
            budgets.charge(at(0), session(number), 1);
        }
        assert_eq!(budgets.used.len(), Budgets::MIN_CEILING);
        budgets.charge(at(1_000), session(Budgets::MIN_CEILING), 1);
        assert_eq!(budgets.used.len(), 1);
    }
}
