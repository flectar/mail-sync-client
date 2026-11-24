//! An in-memory [`Store`]: a reference for app stores, and what the tests
//! sync. Its merge rule is the simplest one: a deletion from the server
//! wins, otherwise the newer stamp wins.

use crate::client::Secrets;
use crate::clock::Clock;
use crate::engine::{Content, Entry, Mirrored, Pending, Remote, Store};
use crate::error::StoreError;
use crate::identity::ChainOp;
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub struct MemoryStore {
    pub cursor: u64,
    pub seen: u64,
    pub mirror: BTreeMap<[u8; 16], Mirrored>,
    /// At most one pending change per record: the newest.
    pub outbox: BTreeMap<[u8; 16], Pending>,
    /// The app's state.
    pub entries: BTreeMap<[u8; 16], Entry>,
    pub chain: Vec<ChainOp>,
    pub secrets: Option<Secrets>,
}

impl MemoryStore {
    /// A local change: the app's state changes at once, and the change
    /// waits for upload. `None` deletes the record's item.
    pub fn change(&mut self, clock: &Clock, record_id: [u8; 16], entry: Option<Entry>) {
        let content = match entry {
            Some(entry) => {
                self.entries.insert(record_id, entry.clone());
                Content::Entry(entry)
            }
            None => {
                // The deletion names the collection of what it deletes.
                let collection = self
                    .entries
                    .remove(&record_id)
                    .map(|entry| entry.collection)
                    .or_else(|| {
                        self.mirror
                            .get(&record_id)
                            .map(|mirrored| mirrored.content.collection().to_owned())
                    })
                    .unwrap_or_default();
                Content::Deleted { collection }
            }
        };
        let base_seq = self
            .mirror
            .get(&record_id)
            .map_or(0, |mirrored| mirrored.seq);
        self.outbox.insert(
            record_id,
            Pending {
                record_id,
                base_seq,
                stamp: clock.now(),
                content,
            },
        );
    }
}

impl Store for MemoryStore {
    fn cursor(&mut self) -> Result<u64, StoreError> {
        Ok(self.cursor)
    }

    fn seen(&mut self) -> Result<u64, StoreError> {
        Ok(self.seen)
    }

    fn set_seen(&mut self, seq: u64) -> Result<(), StoreError> {
        self.seen = seq;
        Ok(())
    }

    fn mirrored(&mut self, record_id: &[u8; 16]) -> Result<Option<Mirrored>, StoreError> {
        Ok(self.mirror.get(record_id).cloned())
    }

    fn mirrored_ids(&mut self) -> Result<Vec<[u8; 16]>, StoreError> {
        Ok(self.mirror.keys().copied().collect())
    }

    fn apply(&mut self, changes: &[Remote], cursor: u64) -> Result<(), StoreError> {
        for change in changes {
            self.mirror.insert(
                change.record_id,
                Mirrored {
                    seq: change.seq,
                    stamp: change.stamp,
                    content: change.content.clone(),
                    compacted: false,
                },
            );
            let local_wins = match (&change.content, self.outbox.get(&change.record_id)) {
                (Content::Deleted { .. }, _) | (_, None) => false,
                (Content::Entry(_), Some(pending)) => pending.stamp > change.stamp,
            };
            if local_wins {
                if let Some(pending) = self.outbox.get_mut(&change.record_id) {
                    pending.base_seq = change.seq;
                }
                continue;
            }
            self.outbox.remove(&change.record_id);
            match &change.content {
                Content::Entry(entry) => self.entries.insert(change.record_id, entry.clone()),
                Content::Deleted { .. } => self.entries.remove(&change.record_id),
            };
        }
        self.cursor = cursor;
        Ok(())
    }

    fn pending(&mut self, limit: usize) -> Result<Vec<Pending>, StoreError> {
        let mut pending: Vec<Pending> = self.outbox.values().cloned().collect();
        pending.sort_by_key(|change| change.stamp);
        pending.truncate(limit);
        Ok(pending)
    }

    fn committed(&mut self, committed: &[(Pending, u64)]) -> Result<(), StoreError> {
        for (change, seq) in committed {
            self.mirror.insert(
                change.record_id,
                Mirrored {
                    seq: *seq,
                    stamp: change.stamp,
                    content: change.content.clone(),
                    compacted: false,
                },
            );
            match self.outbox.get_mut(&change.record_id) {
                Some(newer) if newer.stamp != change.stamp => newer.base_seq = *seq,
                _ => {
                    self.outbox.remove(&change.record_id);
                }
            }
        }
        Ok(())
    }

    fn discard(&mut self, pending: &Pending) -> Result<(), StoreError> {
        if self
            .outbox
            .get(&pending.record_id)
            .is_some_and(|stored| stored.stamp == pending.stamp)
        {
            self.outbox.remove(&pending.record_id);
        }
        Ok(())
    }

    fn requeue(&mut self, record_id: &[u8; 16], base_seq: u64) -> Result<(), StoreError> {
        if let Some(pending) = self.outbox.get_mut(record_id) {
            pending.base_seq = base_seq;
            return Ok(());
        }
        if let Some(mirrored) = self.mirror.get(record_id) {
            self.outbox.insert(
                *record_id,
                Pending {
                    record_id: *record_id,
                    base_seq,
                    stamp: mirrored.stamp,
                    content: mirrored.content.clone(),
                },
            );
        }
        Ok(())
    }

    fn compacted(&mut self, record_id: &[u8; 16], seq: u64) -> Result<(), StoreError> {
        let Some(mirrored) = self.mirror.get_mut(record_id) else {
            return Ok(());
        };
        if !mirrored.content.is_deleted() {
            return Ok(());
        }
        mirrored.seq = seq;
        mirrored.compacted = true;
        if let Some(pending) = self.outbox.get_mut(record_id) {
            pending.base_seq = seq;
        }
        Ok(())
    }

    fn compactable(
        &mut self,
        before_ms: u64,
        limit: usize,
    ) -> Result<Vec<([u8; 16], u64)>, StoreError> {
        Ok(self
            .mirror
            .iter()
            .filter(|(id, mirrored)| {
                mirrored.content.is_deleted()
                    && !mirrored.compacted
                    && mirrored.seq > 0
                    && mirrored.stamp.ms < before_ms
                    && !self.outbox.contains_key(*id)
            })
            .take(limit)
            .map(|(id, mirrored)| (*id, mirrored.seq))
            .collect())
    }

    fn save_chain(&mut self, chain: &[ChainOp]) -> Result<(), StoreError> {
        self.chain = chain.to_vec();
        Ok(())
    }

    fn save_secrets(&mut self, secrets: &Secrets) -> Result<(), StoreError> {
        self.secrets = Some(secrets.clone());
        Ok(())
    }
}
