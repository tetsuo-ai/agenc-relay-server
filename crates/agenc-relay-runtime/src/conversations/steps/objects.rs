//! Groups and Welcomes, which are read from storage and kept for a while.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::Device;
use agenc_relay_conversations::service::{Download, DownloadPart, GroupObject, WelcomeObject};
use agenc_relay_storage::{ReadPlan, TableId};

use super::{Next, Reading, Rows, done, read};
use crate::RuntimeError;
use crate::conversations::ConversationService;
use crate::conversations::objects::ObjectKey;
use crate::conversations::rows::{DataKind, data_key};
use crate::conversations::upkeep::Damage;
use crate::conversations::view::View;
use crate::state_core::StateCoreContext;
use crate::sync::Arc;

impl ConversationService {
    pub(super) fn begin_download(
        &mut self,
        context: &StateCoreContext,
        caller: &Device,
        request: &Download,
    ) -> Next {
        let (key, epoch) = View::of(context).object(caller, request)?;
        match self.objects.get(key) {
            Some(object) => {
                let part = DownloadPart::cut(epoch.epoch, object.bytes(), request.offset);
                done::<Download>(Ok(part))
            }
            None => read_object(key, epoch.group + epoch.welcome),
        }
    }

    /// Keeps a group or a Welcome that was read. If it is damaged, the conversation has to do
    /// without it.
    pub(super) fn object_read(
        &mut self,
        context: &StateCoreContext,
        key: ObjectKey,
        mut rows: Rows,
    ) -> Result<(), RuntimeError> {
        let ObjectKey {
            conversation: id,
            group,
            kind,
            sequence,
        } = key;
        let known = context.conversations().get(id);
        let known = known.and_then(|known| known.group.as_ref());
        let mut epochs = known
            .filter(|known| known.number == group)
            .into_iter()
            .flat_map(|known| known.log.epochs());
        let is_there = epochs.any(|epoch| {
            epoch.sequence == sequence && (kind != DataKind::Welcome || epoch.welcome > 0)
        });
        if !is_there {
            // It has been deleted in the meantime.
            return Ok(());
        }
        let group = rows.take(&data_key(id, DataKind::Group, sequence)?);
        let welcome = rows.take(&data_key(id, DataKind::Welcome, sequence)?);
        let object = match kind {
            DataKind::Welcome => group.zip(welcome).and_then(|(group, welcome)| {
                let ratchet_tree = GroupObject::decode(&group).ok()?.ratchet_tree;
                let object = WelcomeObject {
                    sequence,
                    welcome,
                    ratchet_tree,
                };
                object.encode().ok()
            }),
            _ => group.filter(|group| GroupObject::decode(group).is_ok()),
        };
        let Some(object) = object else {
            let damage = match kind {
                DataKind::Welcome => Damage::Welcome(id, sequence),
                _ => Damage::Group(id, sequence),
            };
            self.upkeep.report(context, damage);
            return Err(RuntimeError::InvalidValue);
        };
        let object = self.keep(&context.backing_reservations(), object)?;
        self.objects.insert(key, Arc::new(object));
        Ok(())
    }
}

/// Has a group or a Welcome read. A Welcome goes with the tree of its group.
pub(super) fn read_object(key: ObjectKey, bytes: u64) -> Next {
    let row = |kind| data_key(key.conversation, kind, key.sequence);
    let mut keys = vec![row(DataKind::Group)?];
    if key.kind == DataKind::Welcome {
        keys.push(row(DataKind::Welcome)?);
    }
    let plan = ReadPlan::exact_keys(TableId::ConversationData, keys);
    let plan = plan.map_err(RuntimeError::from)?;
    let bytes = usize::try_from(bytes).map_err(|_| RuntimeError::Overflow)?;
    read(plan, bytes, Reading::Object(key))
}
