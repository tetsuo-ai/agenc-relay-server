//! Tokens that tell tasks to end. A token that is cancelled also cancels its children and their
//! children, but never its parent.

use tokio::sync::watch;

use crate::RuntimeError;
use crate::sync::{Arc, Mutex, Weak, lock};

/// How many children a token can have at a time. The connections of all clients are children of the
/// same one.
pub const MAX_CHILD_TOKENS: usize = 262_144;

struct Inner {
    flag: watch::Sender<bool>,
    children: Mutex<Vec<Weak<Inner>>>,
}

/// Tells the tasks that have it, or one of its children, to end. A clone is the same token.
#[derive(Clone)]
pub struct CancellationToken {
    inner: Arc<Inner>,
}

impl CancellationToken {
    /// A token without a parent.
    #[must_use]
    pub fn root() -> Self {
        Self {
            inner: Arc::new(Inner {
                flag: watch::Sender::new(false),
                children: Mutex::new(Vec::new()),
            }),
        }
    }

    /// A child of this token. It is cancelled from the beginning if this token already is.
    pub fn child(&self) -> Result<Self, RuntimeError> {
        let mut children = lock(&self.inner.children);
        if children.len() == children.capacity() || children.len() >= MAX_CHILD_TOKENS {
            children.retain(|weak| weak.strong_count() > 0);
            // With room for as many again, this is not done for every child.
            let living = children.len();
            children.reserve(living);
        }
        if children.len() >= MAX_CHILD_TOKENS {
            return Err(RuntimeError::LimitExceeded);
        }
        let child = Arc::new(Inner {
            flag: watch::Sender::new(*self.inner.flag.borrow()),
            children: Mutex::new(Vec::new()),
        });
        children.push(Arc::downgrade(&child));
        Ok(Self { inner: child })
    }

    /// Cancels this token and everything below it.
    pub fn cancel(&self) {
        let mut pending = vec![Arc::clone(&self.inner)];
        while let Some(node) = pending.pop() {
            node.flag.send_replace(true);
            let children = lock(&node.children);
            pending.extend(children.iter().filter_map(Weak::upgrade));
        }
    }

    /// Whether this token or one above it was cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.inner.flag.borrow()
    }

    /// Ends when this token is cancelled.
    pub async fn cancelled(&self) {
        let mut receiver = self.inner.flag.subscribe();
        while !*receiver.borrow_and_update() {
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }

    /// How many children are still in use.
    #[must_use]
    pub fn live_children(&self) -> usize {
        let mut children = lock(&self.inner.children);
        children.retain(|weak| weak.strong_count() > 0);
        children.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_a_parent_reaches_every_descendant_but_not_the_reverse()
    -> Result<(), RuntimeError> {
        let root = CancellationToken::root();
        let listener = root.child()?;
        let connection = listener.child()?;
        let sibling = root.child()?;
        assert!(!connection.is_cancelled());

        connection.cancel();
        assert!(connection.is_cancelled());
        assert!(!listener.is_cancelled());
        assert!(!root.is_cancelled());

        let waiter = tokio::spawn({
            let sibling = sibling.clone();
            async move { sibling.cancelled().await }
        });
        root.cancel();
        assert!(listener.is_cancelled());
        assert!(sibling.is_cancelled());
        waiter.await.map_err(|_| RuntimeError::Cancelled)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_child_of_a_cancelled_parent_starts_cancelled_and_resolves_at_once()
    -> Result<(), RuntimeError> {
        let root = CancellationToken::root();
        root.cancel();
        let child = root.child()?;
        assert!(child.is_cancelled());
        child.cancelled().await;
        Ok(())
    }

    /// Every connection is a child of the same token.
    #[test]
    fn a_token_does_not_keep_the_children_that_are_gone() -> Result<(), RuntimeError> {
        let root = CancellationToken::root();
        let first = root.child()?;
        for _ in 0..10_000 {
            root.child()?;
        }
        assert!(lock(&root.inner.children).capacity() < 10);
        root.cancel();
        assert!(first.is_cancelled());
        Ok(())
    }

    #[test]
    fn a_token_has_room_again_when_its_children_are_gone() -> Result<(), RuntimeError> {
        let root = CancellationToken::root();
        let mut held = Vec::with_capacity(MAX_CHILD_TOKENS);
        for _ in 0..MAX_CHILD_TOKENS {
            held.push(root.child()?);
        }
        assert_eq!(root.child().err(), Some(RuntimeError::LimitExceeded));
        assert_eq!(root.live_children(), MAX_CHILD_TOKENS);
        held.clear();
        let survivor = root.child()?;
        assert_eq!(root.live_children(), 1);
        drop(survivor);
        assert_eq!(root.live_children(), 0);
        Ok(())
    }
}
