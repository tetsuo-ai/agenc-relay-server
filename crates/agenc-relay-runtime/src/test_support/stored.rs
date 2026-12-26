//! Accounts, sessions and channels that storage knows, so that a restart finds them again.
#![forbid(unsafe_code)]

use agenc_relay_domain::{
    AccountState, CanonicalCommand, DomainError, MutationPlan, PlanDecision, SessionSeed,
};
use agenc_relay_types::{DisplayName, Nickname};

use super::*;
use crate::state_core::durable::RecordWrite;

impl StateCoreFixture {
    /// Stores an account with a login and a password.
    pub(crate) async fn store_account(&mut self, seed: u8) -> TestResult<(AccountId, Generation)> {
        let account = agenc_relay_testkit::account_id(seed);
        let generation = agenc_relay_types::Generation::new(1);
        let domain = self.context_mut()?.domain();
        let state = AccountState::new(account, [seed; 32], generation, domain.revision());
        let plan = domain.plan_account_created(state)?;
        let rows = login_rows(account, plan.resulting_revision(), generation, seed)?;
        self.store(plan, rows).await?;
        Ok((account, generation))
    }

    /// Stores the session of a user who is connected to this relay.
    pub(crate) async fn store_session(
        &mut self,
        seed: u8,
        nickname: &str,
        account: Option<(AccountId, Generation)>,
    ) -> TestResult<DomainTestIdentity> {
        let home_server_id = self.identity.server_id;
        let domain = self.context_mut()?.domain();
        let user = DomainTestIdentity {
            session_id: SessionId::from_bytes([seed; 16]),
            user_id: UserId::from_bytes([seed.wrapping_add(64); 16]),
            account_id: account.map(|(account, _)| account),
        };
        let guest = agenc_relay_types::Generation::new(0);
        let plan = domain.plan_session_opened(SessionSeed {
            session_id: user.session_id,
            user_id: user.user_id,
            home_server_id,
            account_id: user.account_id,
            device: None,
            account_session_generation: account.map_or(guest, |(_, generation)| generation),
            nickname: Nickname::parse(nickname)?,
            display_name: DisplayName::prepare(nickname)?,
            public_cloak: agenc_relay_testkit::deterministic_cloak(seed)?,
            created_at_utc: UtcSecond::from_unix_seconds(1_000),
            revision: domain.revision(),
        })?;
        self.store(plan, Vec::new()).await?;
        Ok(user)
    }

    /// Stores what a command of a user changes.
    pub(crate) async fn store_change(
        &mut self,
        user: DomainTestIdentity,
        command: &dyn Fn() -> Result<CanonicalCommand, DomainError>,
    ) -> TestResult {
        let PlanDecision::Mutation(plan) = plan_live(self.context_mut()?, user, command)? else {
            return Err("the command changes nothing".into());
        };
        self.store(plan, Vec::new()).await
    }

    async fn store(&mut self, plan: MutationPlan, rows: Vec<RecordWrite>) -> TestResult {
        let context = self.context_mut()?;
        let nobody = FanoutRequest::empty();
        let staged = context.stage_durable_with_records(plan, nobody, None, rows);
        staged.map_err(|refused| format!("{refused:?}"))?;
        self.commit_staged_batch().await
    }
}
