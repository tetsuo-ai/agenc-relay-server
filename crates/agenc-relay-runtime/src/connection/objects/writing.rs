//! Writes the answers and the notices for one client.

use super::{Leaving, Objects};
use crate::sync::Arc;

/// Cuts the objects for one client into lines, one line at a time.
pub(in crate::connection) struct ObjectWriter {
    objects: Arc<Objects>,
    leaving: Option<Leaving>,
}

impl ObjectWriter {
    pub(in crate::connection) const fn new(objects: Arc<Objects>) -> Self {
        Self {
            objects,
            leaving: None,
        }
    }

    /// The next line of an object, as it goes to the client. There is none if no object waits or
    /// if the connection closes.
    pub(in crate::connection) fn next_line(&mut self) -> Option<String> {
        let start = self.objects.line_start()?;
        self.objects.supply(&mut self.leaving);
        let leaving = self.leaving.as_mut()?;
        let text = leaving.next_line()?;
        if leaving.is_over() && !leaving.is_notice() {
            self.objects.answer_leaves();
        }
        Some([start, &text, "\r\n"].concat())
    }

    /// Has to be called when the line is in the socket.
    pub(in crate::connection) fn line_written(&mut self) {
        let Some(object) = self.leaving.take_if(|object| object.is_over()) else {
            return;
        };
        let is_answer = !object.is_notice();
        // Its memory comes back before the next request is taken up.
        drop(object);
        self.objects.object_written(is_answer);
    }
}
