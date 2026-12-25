//! Key packages that a device asks for to add another account.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::Device;
use agenc_relay_conversations::service::ClaimPackages;
use agenc_relay_conversations::stored::StoredLastResort;
use agenc_relay_storage::{ReadPlan, StoredKey, TableId};

use super::{Next, Reading, Rows, read, require_time, store};
use crate::RuntimeError;
use crate::conversations::ConversationService;
use crate::conversations::budgets::Budget;
use crate::conversations::rows::{last_resort_key, one_time_key};
use crate::conversations::update::Update;
use crate::conversations::view::{Pick, View};
use crate::state_core::StateCoreContext;

/// Key packages that are handed out.
#[derive(Default)]
pub(in crate::conversations) struct Picked {
    /// Those that were read. `None`: it cannot be read.
    found: Vec<(Pick, Option<Vec<u8>>)>,
    /// Those that are being read.
    wanted: Vec<Pick>,
    /// Those that are in another table.
    others: Vec<Pick>,
}

impl ConversationService {
    pub(super) fn begin_claim(
        &mut self,
        context: &StateCoreContext,
        caller: &Device,
        request: &ClaimPackages,
    ) -> Next {
        require_time(context)?;
        let budget = Budget::Claims(request.account);
        let is_generous = self.budgets.check(context.now(), budget, 1).is_ok();
        let view = View::of(context);
        let picks = view.choose_packages(caller, request, is_generous)?;
        self.read_packages(context, caller, request, Vec::new(), picks)
    }

    /// Has the chosen key packages read. There are two kinds, each in its own table. When all are
    /// there, they are handed out.
    fn read_packages(
        &mut self,
        context: &StateCoreContext,
        caller: &Device,
        request: &ClaimPackages,
        found: Vec<(Pick, Option<Vec<u8>>)>,
        left: Vec<Pick>,
    ) -> Next {
        let Some((_, first)) = left.first() else {
            return self.hand_out(context, caller, request, found);
        };
        let table = match first {
            Some(_) => TableId::OneTimeKeyPackage,
            None => TableId::KeyPackage,
        };
        let is_first_kind = first.is_some();
        let (wanted, others): (Vec<_>, Vec<_>) = left
            .into_iter()
            .partition(|(_, one_time)| one_time.is_some() == is_first_kind);
        let keys: Result<Vec<_>, _> = wanted.iter().map(package_key).collect();
        let plan = ReadPlan::exact_keys(table, keys?).map_err(RuntimeError::from)?;
        let bytes = wanted.len() * StoredLastResort::MAX_BYTES;
        let picked = Picked {
            found,
            wanted,
            others,
        };
        read(plan, bytes, Reading::Packages(picked))
    }

    fn hand_out(
        &mut self,
        context: &StateCoreContext,
        caller: &Device,
        request: &ClaimPackages,
        found: Vec<(Pick, Option<Vec<u8>>)>,
    ) -> Next {
        let is_one_time = found.iter().any(|((_, one_time), _)| one_time.is_some());
        let mut update = Update::default();
        let Some(claimed) = View::of(context).hand_out(found, &mut update)? else {
            // Somebody else was faster.
            return self.begin_claim(context, caller, request);
        };
        if is_one_time {
            let budget = Budget::Claims(request.account);
            self.budgets.charge(context.now(), budget, 1);
        }
        store::<ClaimPackages>(update, claimed)
    }

    pub(super) fn packages_read(
        &mut self,
        context: &StateCoreContext,
        caller: &Device,
        request: &ClaimPackages,
        picked: Picked,
        mut rows: Rows,
    ) -> Next {
        let Picked {
            mut found,
            wanted,
            others,
        } = picked;
        for pick in wanted {
            let row = rows.take(&package_key(&pick)?);
            let package = match pick.1 {
                Some(_) => row,
                None => row
                    .and_then(|row| StoredLastResort::decode(&row).ok())
                    .map(|row| row.package),
            };
            found.push((pick, package));
        }
        self.read_packages(context, caller, request, found, others)
    }
}

fn package_key((device, one_time): &Pick) -> Result<StoredKey, RuntimeError> {
    match one_time {
        Some(hash) => one_time_key(*device, hash),
        None => last_resort_key(*device),
    }
}
