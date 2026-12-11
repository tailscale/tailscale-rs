use core::fmt::{Debug, Formatter};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError, Weak},
};

use arc_swap::ArcSwap;
use ts_keys::NodePublicKey;

use crate::{PeerId, keys::RecvKey, messages::SessionId};

/// Published receive keys, by the session ID that appears on their packets.
pub(crate) type SessionTable = HashMap<SessionId, Arc<RecvKey>>;

/// Session ID state shared with [`SessionHandle`]s and the fast path.
#[derive(Default)]
pub(crate) struct Sessions {
    /// Every allocated session ID, published or not. Its lock also serializes writers of
    /// `published`.
    allocated: Mutex<HashMap<SessionId, PeerId>>,
    /// Receive keys of confirmed sessions, readable without locking.
    ///
    /// Copied on write: sessions change a couple of times per peer every two minutes, while
    /// readers look up once per chunk.
    published: ArcSwap<SessionTable>,
}

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<SessionId, PeerId>> {
        // The map is never left half-updated, so a poisoned lock is still consistent.
        self.allocated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Return the published receive key for `id`, if any.
    pub(crate) fn lookup(&self, id: SessionId) -> Option<Arc<RecvKey>> {
        self.published.load().get(&id).cloned()
    }

    fn update_published(&self, f: impl FnOnce(&mut SessionTable)) {
        let mut table = SessionTable::clone(&self.published.load());
        f(&mut table);
        self.published.store(Arc::new(table));
    }
}

/// Tracks and allocates session IDs for peer sessions.
#[derive(Default)]
pub struct IdMap {
    sessions: Arc<Sessions>,
    // TODO: track recently abandoned session IDs, avoid reusing them for
    // one or two session lifetimes to avoid confusion with reordered packets.
    node_keys: HashMap<NodePublicKey, PeerId>,
}

impl IdMap {
    /// Return the peer handle for a node public key, if any.
    pub fn get_by_nodekey(&self, key: &NodePublicKey) -> Option<PeerId> {
        self.node_keys.get(key).copied()
    }

    /// Return the peer handle for a session, if any.
    pub fn get_by_session_id(&self, key: &SessionId) -> Option<PeerId> {
        self.sessions.lock().get(key).copied()
    }

    /// Add a peer handle for communicating with the given peer pubkey.
    ///
    /// Returns `false` if a peer already exists for the key.
    pub fn add_peer(&mut self, id: PeerId, key: &NodePublicKey) -> bool {
        if self.node_keys.contains_key(key) {
            return false;
        }

        self.node_keys.insert(*key, id);
        true
    }

    /// Delete the peer handle for the given key.
    ///
    /// Panics if there is no peer currently using that key.
    pub fn remove_peer(&mut self, key: &NodePublicKey) {
        self.node_keys.remove(key).unwrap();
    }

    /// Allocate a new session ID for communication with the given peer.
    ///
    /// Note that due to key rotation, a peer can have multiple session IDs in use at once.
    pub fn allocate_session(&mut self, peer: PeerId) -> SessionHandle {
        let mut sessions = self.sessions.lock();
        loop {
            let ret = SessionId::random();
            if sessions.contains_key(&ret) {
                continue;
            }
            sessions.insert(ret, peer);
            return SessionHandle {
                sessions: Arc::downgrade(&self.sessions),
                id: ret,
            };
        }
    }

    /// The shared session state, for the fast path.
    pub(crate) fn sessions(&self) -> &Arc<Sessions> {
        &self.sessions
    }
}

/// A handle for a receiving session.
///
/// Dropping the handle frees the session ID and unpublishes its receive key, if it was
/// published.
pub struct SessionHandle {
    sessions: Weak<Sessions>,
    id: SessionId,
}

impl SessionHandle {
    /// Return the wire ID for this session.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Make `key` visible to the fast path under this handle's session ID.
    ///
    /// # Panics
    ///
    /// If `key` is for a different session ID.
    pub(crate) fn publish(&self, key: &Arc<RecvKey>) {
        assert_eq!(
            key.id(),
            self.id,
            "publishing key under the wrong session ID"
        );
        let Some(sessions) = self.sessions.upgrade() else {
            return;
        };
        let _guard = sessions.lock();
        sessions.update_published(|table| {
            table.insert(self.id, key.clone());
        });
    }
}

impl Debug for SessionHandle {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&self.id, f)
    }
}

impl AsRef<SessionId> for SessionHandle {
    fn as_ref(&self) -> &SessionId {
        &self.id
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        let Some(sessions) = self.sessions.upgrade() else {
            return;
        };
        let mut allocated = sessions.lock();
        // Unpublish before freeing the ID, so a reallocated ID can't briefly map to this key.
        if sessions.published.load().contains_key(&self.id) {
            sessions.update_published(|table| {
                table.remove(&self.id);
            });
        }
        allocated.remove(&self.id).unwrap();
    }
}
