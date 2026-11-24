//! Records (SPEC §4.5, §6.5, §6.6, §8): the app's state, sealed into
//! records and kept the same on every device.
//!
//! The app implements [`Store`] on its database and decides how to merge;
//! this module seals and opens records, orders them with [`Stamp`]s, and
//! runs the pull and push protocol, including conflicts, expired cursors
//! and servers that lost data.
//!
//! A deletion is a record of its own, sealed and stamped by the member that
//! made it. The server's own deletions, bare tombstones, carry neither, so
//! they delete nothing here: anyone who runs the server could make them.

use crate::client::{Secrets, SyncClient};
use crate::clock::Stamp;
use crate::error::{Error, Result, StoreError};
use crate::http::CommitOutcome;
use crate::identity::ChainOp;
use crate::sse::Event;
use flectar_mail_sync_crypto::{RootKey, collection_tag, open_record, seal_record};
use flectar_mail_sync_proto::{
    Bytes, CommitItem, CommitRequest, Conflict, ErrorCode, Limits, Record,
};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Rounds of pull and push before a sync gives way to other writers.
const SYNC_ROUNDS: usize = 5;
/// Batches one push sends at most, as a guard against a store that never
/// empties its outbox.
const MAX_BATCHES: usize = 10_000;
/// Version 2 seals deletions as records (see the SPEC on records).
/// Version 1 records, which are all changes, still open.
const ENVELOPE_VERSION: u32 = 2;
/// How old a sealed deletion gets before it gives way to a bare tombstone,
/// which the server drops in turn after its tombstone retention, so
/// deletions don't fill a group's storage for good. The server keeps
/// tombstones for as long by default (see the SPEC's limits).
const COMPACT_AFTER_MS: u64 = 180 * 24 * 60 * 60 * 1000;

/// A record's content as the app sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// What kind of state the record holds, such as `pref` or `account`.
    pub collection: String,
    /// The version of the collection's body format.
    pub schema: u32,
    pub body: serde_json::Value,
}

/// What one version of a record holds: an item, or its deletion. A member
/// seals and stamps either one, so no server can make up a deletion, and
/// none can tell a deletion from a small change.
#[derive(Clone, Debug, PartialEq)]
pub enum Content {
    Entry(Entry),
    /// A member deleted the record, which held an item of `collection`.
    Deleted {
        collection: String,
    },
}

impl Content {
    /// The collection of the item, or of the item that was deleted.
    pub fn collection(&self) -> &str {
        match self {
            Self::Entry(entry) => &entry.collection,
            Self::Deleted { collection } => collection,
        }
    }

    /// The item, unless the record was deleted.
    pub fn entry(&self) -> Option<&Entry> {
        match self {
            Self::Entry(entry) => Some(entry),
            Self::Deleted { .. } => None,
        }
    }

    pub fn into_entry(self) -> Option<Entry> {
        match self {
            Self::Entry(entry) => Some(entry),
            Self::Deleted { .. } => None,
        }
    }

    pub fn is_deleted(&self) -> bool {
        matches!(self, Self::Deleted { .. })
    }
}

/// A server version of a record that a member sealed, handed to
/// [`Store::apply`].
#[derive(Clone, Debug, PartialEq)]
pub struct Remote {
    pub record_id: [u8; 16],
    pub seq: u64,
    pub stamp: Stamp,
    pub content: Content,
}

/// The last server version of a record a store knows: the base of merges.
#[derive(Clone, Debug, PartialEq)]
pub struct Mirrored {
    pub seq: u64,
    /// The newest stamp seen for the record, its deletion's included, so an
    /// older version replayed later is refused.
    pub stamp: Stamp,
    /// The item, or its deletion: kept with its collection, so this device
    /// can seal the deletion again for a server that lost it.
    pub content: Content,
    /// For a deletion: the server no longer holds it sealed, only a bare
    /// tombstone or nothing (see [`Store::compacted`]).
    pub compacted: bool,
}

/// A local change waiting to be uploaded.
///
/// Record ids are random per item. Collections keyed by name, such as
/// preferences, write a default value instead of deleting, since a deleted
/// record's id should not come back: a device with a slow clock could
/// stamp it older than the deletion others remember.
#[derive(Clone, Debug, PartialEq)]
pub struct Pending {
    pub record_id: [u8; 16],
    /// The mirrored `seq` the change was made on; 0 for a new record.
    pub base_seq: u64,
    /// From [`crate::Clock::now`] when the change was made.
    pub stamp: Stamp,
    /// The new item, or the deletion of the record's item.
    pub content: Content,
}

/// Where a device keeps its sync state. The app implements it on its
/// database; each method should be one transaction.
pub trait Store: Send {
    /// The sequence number up to which server changes are applied.
    fn cursor(&mut self) -> std::result::Result<u64, StoreError>;

    /// The highest sequence number this device knows the server reached,
    /// from its reads and its own commits. A server below it lost data.
    fn seen(&mut self) -> std::result::Result<u64, StoreError>;

    fn set_seen(&mut self, seq: u64) -> std::result::Result<(), StoreError>;

    fn mirrored(
        &mut self,
        record_id: &[u8; 16],
    ) -> std::result::Result<Option<Mirrored>, StoreError>;

    fn mirrored_ids(&mut self) -> std::result::Result<Vec<[u8; 16]>, StoreError>;

    /// Apply server changes, then set the cursor. For each change, update
    /// the mirror, merge the change into the app's state, and rebase any
    /// pending change of the record on it (`base_seq` = the change's
    /// `seq`), or drop the pending change if the merge made it moot.
    ///
    /// A pending change that survives a merge, a deletion included, must
    /// have a newer stamp than the change it was merged with: keep its own
    /// if it is newer, or stamp the merged result with
    /// [`crate::Clock::now`]. Readers refuse versions older than ones they
    /// saw, as rollbacks.
    ///
    /// A deletion is a member's change like any other. Mirror it with its
    /// stamp and collection. A version from a change is never compacted.
    fn apply(&mut self, changes: &[Remote], cursor: u64) -> std::result::Result<(), StoreError>;

    /// Pending local changes, oldest first, at most `limit`.
    fn pending(&mut self, limit: usize) -> std::result::Result<Vec<Pending>, StoreError>;

    /// These pending changes were stored at the given sequence numbers:
    /// mirror them, as not compacted. If a record changed again meanwhile,
    /// keep its newer pending change and rebase it on the new `seq`.
    fn committed(&mut self, committed: &[(Pending, u64)]) -> std::result::Result<(), StoreError>;

    /// Drop a pending change that needs no upload: the deletion of a record
    /// the server never had.
    fn discard(&mut self, pending: &Pending) -> std::result::Result<(), StoreError>;

    /// Upload the mirrored version of a record again, on `base_seq`, a
    /// deletion included: the server lost it, served an older one, or
    /// deleted it with no member's word for it. A newer pending change of
    /// the record only gets the new base.
    fn requeue(
        &mut self,
        record_id: &[u8; 16],
        base_seq: u64,
    ) -> std::result::Result<(), StoreError>;

    /// The server no longer holds the sealed deletion of a record mirrored
    /// as deleted: it holds a bare tombstone at `seq`, or nothing, when
    /// `seq` is 0. A device compacted it (see [`Store::compactable`]), or
    /// the server lost or dropped it. The deletion stands. Keep it mirrored,
    /// with its stamp, at `seq`, as compacted, and rebase a pending change
    /// of the record on `seq`.
    fn compacted(&mut self, record_id: &[u8; 16], seq: u64) -> std::result::Result<(), StoreError>;

    /// Mirrored deletions the server still holds sealed, stamped before
    /// `before_ms`, with no pending change: at most `limit` record ids, each
    /// with its mirrored `seq`. They give way to bare tombstones now.
    fn compactable(
        &mut self,
        before_ms: u64,
        limit: usize,
    ) -> std::result::Result<Vec<([u8; 16], u64)>, StoreError>;

    /// Keep the verified chain, in the app's database.
    fn save_chain(&mut self, chain: &[ChainOp]) -> std::result::Result<(), StoreError>;

    /// Keep the device's secrets, in the OS key store.
    fn save_secrets(&mut self, secrets: &Secrets) -> std::result::Result<(), StoreError>;
}

/// What a sync did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub pulled: usize,
    pub pushed: usize,
    /// Versions the server served that this device refused, and uploaded
    /// its own again: ones older than a version it saw, and deletions no
    /// member sealed.
    pub refused: usize,
    /// The server had lost changes this device saw; they were uploaded
    /// again.
    pub restored: bool,
    /// Records that failed to open or parse, and were skipped: a member's
    /// bug, or tampering. One bad record must not stop sync for good.
    pub unreadable: usize,
    pub high_seq: u64,
    /// The server refused uploads until the group pays (SPEC §6.14). What
    /// was downloaded is in the store; local changes, deletions included,
    /// stay pending.
    pub payment_required: bool,
    /// Why the server refused uploads, when trying again at once won't
    /// help: the group is out of storage, or the server is full or takes
    /// smaller requests. What was downloaded is in the store; local changes
    /// stay pending.
    pub upload_refused: Option<ErrorCode>,
    /// Local changes larger than the server takes, left pending until they
    /// shrink.
    pub too_large: usize,
    /// Old sealed deletions that gave way to bare tombstones.
    pub compacted: usize,
}

#[derive(Serialize, Deserialize)]
struct WireStamp {
    ms: u64,
    counter: u32,
    device: Bytes,
}

/// The plaintext of a record. Unknown fields from newer versions are
/// ignored; new fields must be safe to drop.
#[derive(Serialize, Deserialize)]
struct Envelope {
    v: u32,
    collection: String,
    /// The body's schema; a deletion has neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    schema: Option<u32>,
    stamp: WireStamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<serde_json::Value>,
    /// The member deleted the record. Version 2 on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    deleted: bool,
}

fn store<T>(result: std::result::Result<T, StoreError>) -> Result<T> {
    result.map_err(Error::Store)
}

fn record_id(record: &Record) -> Result<[u8; 16]> {
    record
        .record_id
        .to_array()
        .ok_or_else(|| Error::Malformed("record id".into()))
}

/// Seal a change, a deletion as much as an item, under the current key.
fn seal(root: &RootKey, group_id: &[u8; 16], epoch: u64, pending: &Pending) -> Result<CommitItem> {
    let (schema, body, deleted) = match &pending.content {
        Content::Entry(entry) => (Some(entry.schema), Some(entry.body.clone()), false),
        Content::Deleted { .. } => (None, None, true),
    };
    let collection = pending.content.collection();
    let plaintext = serde_json::to_vec(&Envelope {
        v: ENVELOPE_VERSION,
        collection: collection.to_owned(),
        schema,
        stamp: WireStamp {
            ms: pending.stamp.ms,
            counter: pending.stamp.counter,
            device: Bytes::from(pending.stamp.device),
        },
        body,
        deleted,
    })
    .map_err(|error| Error::Malformed(error.to_string()))?;
    let tag = collection_tag(&root.tag_key(epoch), collection);
    let (nonce, ciphertext) = seal_record(
        &root.record_key(epoch),
        group_id,
        &pending.record_id,
        &tag,
        epoch,
        &plaintext,
    )?;
    Ok(CommitItem {
        record_id: Bytes::from(pending.record_id),
        expected_seq: pending.base_seq,
        deleted: false,
        tag: Some(Bytes::from(tag)),
        epoch: Some(epoch),
        nonce: Some(Bytes::from(nonce)),
        ciphertext: Some(Bytes(ciphertext)),
    })
}

fn open(root: &RootKey, group_id: &[u8; 16], record: &Record) -> Result<(Stamp, Content)> {
    let malformed = || Error::Malformed("record payload".into());
    let (Some(tag), Some(epoch), Some(nonce), Some(ciphertext)) =
        (&record.tag, record.epoch, &record.nonce, &record.ciphertext)
    else {
        return Err(malformed());
    };
    let tag: [u8; 16] = tag.to_array().ok_or_else(malformed)?;
    let plaintext = open_record(
        &root.record_key(epoch),
        group_id,
        &record_id(record)?,
        &tag,
        epoch,
        &nonce.to_array().ok_or_else(malformed)?,
        ciphertext.as_slice(),
    )?;
    let envelope: Envelope =
        serde_json::from_slice(&plaintext).map_err(|error| Error::Malformed(error.to_string()))?;
    if collection_tag(&root.tag_key(epoch), &envelope.collection) != tag {
        return Err(Error::Untrusted(
            "a record's collection does not match its tag",
        ));
    }
    let stamp = Stamp {
        ms: envelope.stamp.ms,
        counter: envelope.stamp.counter,
        device: envelope.stamp.device.to_array().ok_or_else(malformed)?,
    };
    let content = match (envelope.v, envelope.deleted, envelope.schema, envelope.body) {
        (1 | 2, false, Some(schema), Some(body)) => Content::Entry(Entry {
            collection: envelope.collection,
            schema,
            body,
        }),
        (2, true, None, None) => Content::Deleted {
            collection: envelope.collection,
        },
        _ => return Err(malformed()),
    };
    Ok((stamp, content))
}

enum Pushed {
    Done,
    /// Nothing was stored: these records changed on the server.
    Conflicts(Vec<Conflict>),
    StaleEpoch,
}

/// Errors that refuse a device's uploads for longer than a retry: what it
/// downloaded still counts.
fn refuses_uploads(error: &Error) -> bool {
    matches!(
        error.code(),
        Some(ErrorCode::QuotaExceeded | ErrorCode::ServerFull | ErrorCode::PayloadTooLarge)
    )
}

/// The record id of a conflict.
fn conflict_id(conflict: &Conflict) -> Option<[u8; 16]> {
    conflict.record_id.0.as_slice().try_into().ok()
}

/// After a commit conflicted, the pull brought every newer version this
/// device could read, and rebased its changes on them. A version it could
/// not read never comes: the change goes over it, on the server's `seq`.
fn rebase_unreadable(store: &mut dyn Store, conflicts: &[Conflict]) -> Result<()> {
    for conflict in conflicts {
        let Some(id) = conflict_id(conflict) else {
            continue;
        };
        let seen = self::store(store.mirrored(&id))?.map_or(0, |mirrored| mirrored.seq);
        if seen < conflict.current_seq {
            self::store(store.requeue(&id, conflict.current_seq))?;
        }
    }
    Ok(())
}

impl SyncClient {
    async fn limits(&self) -> Result<Limits> {
        Ok(self
            .limits
            .get_or_try_init(|| async { self.http.info().await.map(|info| info.limits) })
            .await?
            .clone())
    }

    /// Store the chain and secrets if they changed since they were last
    /// stored.
    async fn persist(&self, store: &mut dyn Store) -> Result<()> {
        let chain = self.chain.lock().await;
        let mut persisted = self.persisted.lock().await;
        let now = (
            chain.ops.len(),
            chain.roots.keys().copied().collect::<Vec<_>>(),
        );
        if persisted.0 != now.0 {
            self::store(store.save_chain(&chain.ops))?;
        }
        if persisted.1 != now.1 {
            self::store(store.save_secrets(&Secrets {
                identity: self.identity.clone(),
                roots: chain.roots.clone(),
            }))?;
        }
        *persisted = now;
        Ok(())
    }

    /// Bring `store` and the server in line: verify the chain, finish a
    /// due key rotation, pull and merge server changes, push local ones.
    /// When the server refuses uploads until the group pays, the downloads
    /// still count: see [`SyncReport::payment_required`].
    pub async fn sync(&self, store: &mut dyn Store) -> Result<SyncReport> {
        let mut report = SyncReport::default();
        self.refresh().await?;
        self.rotate_if_due().await?;
        self.persist(store).await?;
        let mut conflicts = Vec::new();
        for _ in 0..SYNC_ROUNDS {
            self.pull(store, &mut report).await?;
            rebase_unreadable(store, &conflicts)?;
            match self.push(store, &mut report).await {
                Ok(Pushed::Done) => break,
                Ok(Pushed::Conflicts(found)) => conflicts = found,
                Ok(Pushed::StaleEpoch) => {
                    self.refresh().await?;
                }
                // Deletions are sealed records too, so they wait for the
                // payment with every other change. The pull still counts.
                Err(Error::PaymentRequired) => {
                    report.payment_required = true;
                    break;
                }
                Err(error) if refuses_uploads(&error) => {
                    report.upload_refused = error.code();
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        self.persist(store).await?;
        Ok(report)
    }

    async fn pull(&self, store: &mut dyn Store, report: &mut SyncReport) -> Result<()> {
        let group_id = self.identity.group_id();
        let cursor = self::store(store.cursor())?;
        let seen = self::store(store.seen())?.max(cursor);
        let mut since = cursor;
        // The whole group is read again: the cursor is older than the
        // tombstone horizon, or the server lost changes.
        let mut full = false;
        let mut present = HashSet::new();
        loop {
            let page = match self
                .authed(
                    |token| async move { self.http.changes(&token, &group_id, since, None).await },
                )
                .await
            {
                Err(error) if error.code() == Some(ErrorCode::Gone) && !full => {
                    full = true;
                    since = 0;
                    continue;
                }
                other => other?,
            };
            if !full && page.high_seq < seen {
                tracing::warn!(
                    "the sync server lost changes this device saw; uploading them again"
                );
                full = true;
                report.restored = true;
                since = 0;
                continue;
            }
            let mut changes = Vec::with_capacity(page.records.len());
            for record in &page.records {
                let id = record_id(record)?;
                if full {
                    present.insert(id);
                }
                if record.deleted {
                    // A bare tombstone: the server's word alone, which
                    // anyone who runs it could give. A member's deletion is
                    // a sealed record. What this device has stays, and goes
                    // back up; a deletion stands as it was sealed.
                    match self::store(store.mirrored(&id))? {
                        Some(mirrored) if mirrored.content.is_deleted() => {
                            self::store(store.compacted(&id, record.seq))?;
                        }
                        Some(_) => {
                            tracing::warn!(
                                seq = record.seq,
                                "a record was deleted with no sealed deletion this device saw; uploading it again"
                            );
                            self::store(store.requeue(&id, record.seq))?;
                            report.refused += 1;
                        }
                        None => {}
                    }
                    continue;
                }
                let (stamp, content) = match self.open_record(&group_id, record).await {
                    Ok(opened) => opened,
                    Err(error @ (Error::Crypto(_) | Error::Malformed(_) | Error::Untrusted(_))) => {
                        tracing::warn!(%error, seq = record.seq, "skipping a record that does not open");
                        report.unreadable += 1;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                self.clock.observe(&stamp);
                let known = self::store(store.mirrored(&id))?.map(|mirrored| mirrored.stamp);
                if known.is_some_and(|known| stamp < known) {
                    // An older version than one this device saw, such as the
                    // record before a member deleted it: the server rolled
                    // the record back. Upload ours again.
                    self::store(store.requeue(&id, record.seq))?;
                    report.refused += 1;
                    continue;
                }
                changes.push(Remote {
                    record_id: id,
                    seq: record.seq,
                    stamp,
                    content,
                });
            }
            let last = page.records.last().map_or(since, |record| record.seq);
            if page.more && last <= since {
                return Err(crate::client::stalled_page());
            }
            let next = if page.more {
                last
            } else {
                page.high_seq.max(last)
            };
            self::store(store.apply(&changes, next))?;
            report.pulled += changes.len();
            report.high_seq = page.high_seq;
            if !page.more {
                // After a full read the server's state is the new baseline:
                // what it lost is queued for upload again.
                self::store(store.set_seen(if full {
                    page.high_seq
                } else {
                    page.high_seq.max(seen)
                }))?;
                break;
            }
            since = last;
        }
        if !full {
            return Ok(());
        }
        // A record the whole group leaves out was deleted with no member's
        // word for it: an expired bare tombstone, or a server that lost or
        // dropped it. What this device has stays, and goes back up. A
        // deletion stands, with nothing left on the server.
        let missing: Vec<[u8; 16]> = self::store(store.mirrored_ids())?
            .into_iter()
            .filter(|id| !present.contains(id))
            .collect();
        for id in missing {
            match self::store(store.mirrored(&id))? {
                Some(mirrored) if mirrored.content.is_deleted() => {
                    self::store(store.compacted(&id, 0))?;
                }
                Some(_) => self::store(store.requeue(&id, 0))?,
                None => {}
            }
        }
        Ok(())
    }

    async fn open_record(&self, group_id: &[u8; 16], record: &Record) -> Result<(Stamp, Content)> {
        let epoch = record
            .epoch
            .ok_or_else(|| Error::Malformed("record epoch".into()))?;
        if epoch > self.chain.lock().await.state.epoch {
            self.refresh().await?;
        }
        open(&self.root_key(epoch).await?, group_id, record)
    }

    async fn push(&self, store: &mut dyn Store, report: &mut SyncReport) -> Result<Pushed> {
        let group_id = self.identity.group_id();
        let limits = self.limits().await?;
        let (epoch, root) = self.current_root().await?;
        // Ciphertext travels as base64 inside JSON; leave room for both.
        let budget = limits.max_request_bytes / 2;
        let batch_records = limits.max_batch_records as usize;
        let mut too_large = HashSet::new();
        for _ in 0..MAX_BATCHES {
            let pending = self::store(store.pending(batch_records))?;
            let mut items = Vec::new();
            let mut batch = Vec::new();
            let mut bytes = 0u64;
            let mut discarded = false;
            for change in pending {
                // Created and deleted before it ever reached the server:
                // there is nothing there to delete. A record the server had
                // and lost still gets its deletion, so the devices that kept
                // it delete it too instead of bringing it back.
                if change.content.is_deleted()
                    && change.base_seq == 0
                    && self::store(store.mirrored(&change.record_id))?.is_none()
                {
                    self::store(store.discard(&change))?;
                    discarded = true;
                    continue;
                }
                let item = seal(&root, &group_id, epoch, &change)?;
                let size = item
                    .ciphertext
                    .as_ref()
                    .map_or(0, |ciphertext| ciphertext.len() as u64);
                if size > limits.max_record_bytes {
                    if too_large.insert(change.record_id) {
                        tracing::warn!(
                            collection = change.content.collection(),
                            "a record is larger than the server takes; it waits"
                        );
                        report.too_large += 1;
                    }
                    continue;
                }
                if !items.is_empty() && bytes + size > budget {
                    break;
                }
                bytes += size;
                items.push(item);
                batch.push(change);
            }
            if items.is_empty() {
                if discarded {
                    continue;
                }
                return self.compact(store, report).await;
            }
            let request = CommitRequest { items };
            let request = &request;
            match self
                .authed(|token| async move { self.http.commit(&token, &group_id, request).await })
                .await
            {
                Ok(CommitOutcome::Committed(response)) => {
                    let committed: Vec<(Pending, u64)> = batch
                        .into_iter()
                        .zip(response.results.iter().map(|result| result.seq))
                        .collect();
                    self::store(store.committed(&committed))?;
                    let seen = self::store(store.seen())?;
                    self::store(store.set_seen(seen.max(response.high_seq)))?;
                    report.pushed += committed.len();
                }
                Ok(CommitOutcome::Conflicts(conflicts)) => return Ok(Pushed::Conflicts(conflicts)),
                Err(error) if error.code() == Some(ErrorCode::StaleEpoch) => {
                    return Ok(Pushed::StaleEpoch);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(Pushed::Done)
    }

    /// Replace sealed deletions older than [`COMPACT_AFTER_MS`] with bare
    /// tombstones. They stand on every device that mirrors them. A device
    /// that missed one meets the tombstone, or nothing, keeps the item and
    /// uploads it again; a device that mirrors the deletion then refuses
    /// that older version and seals the deletion again over it.
    async fn compact(&self, store: &mut dyn Store, report: &mut SyncReport) -> Result<Pushed> {
        let group_id = self.identity.group_id();
        let limit = self.limits().await?.max_batch_records as usize;
        let before = u64::try_from(crate::client::now_ms())
            .unwrap_or(0)
            .saturating_sub(COMPACT_AFTER_MS);
        for _ in 0..MAX_BATCHES {
            let due = self::store(store.compactable(before, limit))?;
            if due.is_empty() {
                return Ok(Pushed::Done);
            }
            let request = CommitRequest {
                items: due
                    .iter()
                    .map(|(id, seq)| CommitItem {
                        record_id: Bytes::from(*id),
                        expected_seq: *seq,
                        deleted: true,
                        ..CommitItem::default()
                    })
                    .collect(),
            };
            let request = &request;
            match self
                .authed(|token| async move { self.http.commit(&token, &group_id, request).await })
                .await?
            {
                CommitOutcome::Committed(response) => {
                    for ((id, _), result) in due.iter().zip(&response.results) {
                        self::store(store.compacted(id, result.seq))?;
                    }
                    let seen = self::store(store.seen())?;
                    self::store(store.set_seen(seen.max(response.high_seq)))?;
                    report.compacted += due.len();
                }
                CommitOutcome::Conflicts(conflicts) => return Ok(Pushed::Conflicts(conflicts)),
            }
        }
        Ok(Pushed::Done)
    }

    /// The group's live events: a new `seq` or chain operation. The stream
    /// ends when the server closes it; reconnect with backoff.
    pub async fn events(&self) -> Result<impl Stream<Item = Result<Event>> + Send + use<>> {
        let group_id = self.identity.group_id();
        self.authed(|token| async move { self.http.events(&token, &group_id).await })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeServer;
    use crate::memory::MemoryStore;
    use serde_json::json;

    const RECORD: [u8; 16] = [1; 16];

    fn pref(value: &str) -> Entry {
        Entry {
            collection: "pref".into(),
            schema: 1,
            body: json!({"key": "theme", "value": value}),
        }
    }

    fn deleted() -> Content {
        Content::Deleted {
            collection: "pref".into(),
        }
    }

    /// A device that starts a group on `server`, and its store.
    async fn device(server: &FakeServer) -> (SyncClient, MemoryStore) {
        let (client, _) = SyncClient::create_group(crate::fake::http(), &server.url)
            .await
            .unwrap();
        (client, MemoryStore::default())
    }

    async fn sync(client: &SyncClient, store: &mut MemoryStore) -> SyncReport {
        client.sync(store).await.unwrap()
    }

    fn set(client: &SyncClient, store: &mut MemoryStore, value: &str) {
        store.change(client.clock(), RECORD, Some(pref(value)));
    }

    fn value(store: &MemoryStore) -> Option<String> {
        store
            .entries
            .get(&RECORD)
            .map(|entry| entry.body["value"].as_str().unwrap().to_owned())
    }

    /// Seal `content` as another member of the group, at a stamp newer than
    /// any this device made, and store it on the server.
    async fn from_another_member(
        client: &SyncClient,
        server: &FakeServer,
        content: Content,
    ) -> Stamp {
        let stamp = Stamp {
            device: [7; 16],
            ..client.clock().now()
        };
        store_sealed(client, server, stamp, content).await;
        stamp
    }

    async fn store_sealed(
        client: &SyncClient,
        server: &FakeServer,
        stamp: Stamp,
        content: Content,
    ) {
        let (epoch, root) = client.current_root().await.unwrap();
        let item = seal(
            &root,
            &client.identity().group_id(),
            epoch,
            &Pending {
                record_id: RECORD,
                base_seq: 0,
                stamp,
                content,
            },
        )
        .unwrap();
        server.state().store(Record {
            record_id: item.record_id,
            seq: 0,
            deleted: item.deleted,
            tag: item.tag,
            epoch: item.epoch,
            nonce: item.nonce,
            ciphertext: item.ciphertext,
        });
    }

    /// What the server holds for the record, opened.
    async fn on_server(client: &SyncClient, server: &FakeServer) -> Option<(Stamp, Content)> {
        let record = server.state().records.get(&RECORD).cloned()?;
        if record.deleted {
            return None;
        }
        let root = client.root_key(record.epoch.unwrap()).await.unwrap();
        Some(open(&root, &client.identity().group_id(), &record).unwrap())
    }

    #[test]
    fn deletions_are_sealed_and_stamped_like_changes() {
        let root = RootKey::from_bytes([3; 32]);
        let stamp = Stamp {
            ms: 1_762_400_000_000,
            counter: 2,
            device: [5; 16],
        };
        let deletion = Pending {
            record_id: RECORD,
            base_seq: 4,
            stamp,
            content: deleted(),
        };
        let item = seal(&root, &[9; 16], 1, &deletion).unwrap();
        assert!(!item.deleted, "a deletion is a put of a sealed record");
        let change = seal(
            &root,
            &[9; 16],
            1,
            &Pending {
                content: Content::Entry(pref("dark")),
                ..deletion.clone()
            },
        )
        .unwrap();
        assert_eq!(
            item.ciphertext.as_ref().unwrap().len(),
            change.ciphertext.as_ref().unwrap().len(),
            "the server can't tell a deletion from a small change"
        );
        let record = Record {
            record_id: item.record_id,
            seq: 5,
            deleted: false,
            tag: item.tag,
            epoch: item.epoch,
            nonce: item.nonce,
            ciphertext: item.ciphertext,
        };
        assert_eq!(open(&root, &[9; 16], &record).unwrap(), (stamp, deleted()));
    }

    /// Seal a plaintext as a member would, whatever it says.
    fn sealed(root: &RootKey, plaintext: &serde_json::Value) -> Record {
        let tag = collection_tag(&root.tag_key(1), "pref");
        let (nonce, ciphertext) = seal_record(
            &root.record_key(1),
            &[9; 16],
            &RECORD,
            &tag,
            1,
            &serde_json::to_vec(plaintext).unwrap(),
        )
        .unwrap();
        Record {
            record_id: Bytes::from(RECORD),
            seq: 1,
            deleted: false,
            tag: Some(Bytes::from(tag)),
            epoch: Some(1),
            nonce: Some(Bytes::from(nonce)),
            ciphertext: Some(Bytes(ciphertext)),
        }
    }

    #[test]
    fn version_one_records_still_open_and_others_must_say_one_thing() {
        let root = RootKey::from_bytes([3; 32]);
        let stamp = json!({"ms": 1, "counter": 0, "device": Bytes::from([5u8; 16])});
        let v1 = sealed(
            &root,
            &json!({"v": 1, "collection": "pref", "schema": 1, "stamp": stamp, "body": {"value": "dark"}}),
        );
        let (_, content) = open(&root, &[9; 16], &v1).unwrap();
        assert_eq!(content.entry().unwrap().body["value"], "dark");
        for plaintext in [
            // Version 1 had no deletions.
            json!({"v": 1, "collection": "pref", "stamp": stamp, "deleted": true}),
            // A deletion carries nothing else.
            json!({"v": 2, "collection": "pref", "schema": 1, "stamp": stamp, "body": {}, "deleted": true}),
            json!({"v": 2, "collection": "pref", "stamp": stamp}),
            json!({"v": 3, "collection": "pref", "schema": 1, "stamp": stamp, "body": {}}),
        ] {
            assert!(
                matches!(
                    open(&root, &[9; 16], &sealed(&root, &plaintext)),
                    Err(Error::Malformed(_))
                ),
                "{plaintext}"
            );
        }
    }

    #[tokio::test]
    async fn a_deletion_the_server_makes_deletes_nothing() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        set(&client, &mut store, "dark");
        sync(&client, &mut store).await;

        let tombstone = server.state().tombstone(RECORD);
        let report = sync(&client, &mut store).await;
        assert_eq!(report.refused, 1);
        assert_eq!(value(&store).as_deref(), Some("dark"));
        // It went back up as this device has it.
        let restored = server.state().records[&RECORD].clone();
        assert!(!restored.deleted && restored.seq > tombstone);
        let (_, content) = on_server(&client, &server).await.unwrap();
        assert_eq!(content, Content::Entry(pref("dark")));
    }

    #[tokio::test]
    async fn a_deletion_a_member_sealed_deletes() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        set(&client, &mut store, "dark");
        sync(&client, &mut store).await;

        let stamp = from_another_member(&client, &server, deleted()).await;
        let report = sync(&client, &mut store).await;
        assert_eq!((report.pulled, report.refused), (1, 0));
        assert_eq!(value(&store), None);
        let mirrored = &store.mirror[&RECORD];
        assert_eq!((mirrored.stamp, &mirrored.content), (stamp, &deleted()));
    }

    #[tokio::test]
    async fn an_older_version_does_not_bring_a_deleted_record_back() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        set(&client, &mut store, "dark");
        sync(&client, &mut store).await;
        let stamp = from_another_member(&client, &server, deleted()).await;
        sync(&client, &mut store).await;

        // The server serves the record's last change again, as it was
        // before the deletion.
        let before = server.state().sealed_versions(RECORD)[0].clone();
        server.state().store(before);
        let report = sync(&client, &mut store).await;
        assert_eq!(report.refused, 1);
        assert_eq!(value(&store), None);
        // The deletion went back up over it, with its own stamp.
        assert_eq!(on_server(&client, &server).await, Some((stamp, deleted())));
    }

    #[tokio::test]
    async fn a_record_left_out_of_a_full_read_stays() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        set(&client, &mut store, "dark");
        sync(&client, &mut store).await;
        // The cursor moves past this device's own change.
        sync(&client, &mut store).await;
        assert_eq!(store.cursor, server.state().high_seq);

        // The record is gone from the server, and the cursor is older than
        // what it dropped, so the device reads everything again.
        {
            let mut state = server.state();
            state.records.remove(&RECORD);
            state.tombstone([2; 16]);
            state.gone = true;
        }
        sync(&client, &mut store).await;
        assert_eq!(value(&store).as_deref(), Some("dark"));
        let (_, content) = on_server(&client, &server).await.unwrap();
        assert_eq!(content, Content::Entry(pref("dark")), "it went back up");
    }

    #[tokio::test]
    async fn a_deletion_waiting_when_the_server_lost_the_record_still_goes_up() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        set(&client, &mut store, "dark");
        sync(&client, &mut store).await;
        sync(&client, &mut store).await;
        store.change(client.clock(), RECORD, None);

        // The server loses the record before the deletion goes up, and the
        // cursor is older than what it dropped.
        {
            let mut state = server.state();
            state.records.remove(&RECORD);
            state.tombstone([2; 16]);
            state.gone = true;
        }
        sync(&client, &mut store).await;
        assert!(store.outbox.is_empty());
        assert_eq!(value(&store), None);
        assert_eq!(on_server(&client, &server).await.unwrap().1, deleted());
    }

    #[tokio::test]
    async fn a_deletion_stands_when_the_server_drops_it() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        set(&client, &mut store, "dark");
        sync(&client, &mut store).await;
        store.change(client.clock(), RECORD, None);
        sync(&client, &mut store).await;
        let deletion = store.mirror[&RECORD].stamp;

        // A bare tombstone over the deletion changes nothing.
        server.state().tombstone(RECORD);
        let report = sync(&client, &mut store).await;
        assert_eq!((report.refused, report.pushed), (0, 0));
        assert!(server.state().records[&RECORD].deleted);

        // Nor does the record leaving the server altogether, and the
        // change before the deletion can't come back after it.
        {
            let mut state = server.state();
            state.records.remove(&RECORD);
            state.tombstone([2; 16]);
            state.gone = true;
        }
        let report = sync(&client, &mut store).await;
        assert_eq!(report.pushed, 0, "nothing to delete on the server");
        assert_eq!(store.mirror[&RECORD].seq, 0);
        let before = server.state().sealed_versions(RECORD)[0].clone();
        server.state().store(before);
        let report = sync(&client, &mut store).await;
        assert_eq!(report.refused, 1);
        assert_eq!(value(&store), None);
        assert_eq!(
            on_server(&client, &server).await,
            Some((deletion, deleted()))
        );
    }

    #[tokio::test]
    async fn old_deletions_give_way_to_bare_tombstones() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        let now = client.clock().now();
        let days_ago = |days: u64| Stamp {
            ms: now.ms - days * 24 * 60 * 60 * 1000,
            counter: 0,
            device: [7; 16],
        };
        store_sealed(
            &client,
            &server,
            days_ago(300),
            Content::Entry(pref("dark")),
        )
        .await;
        store_sealed(&client, &server, days_ago(200), deleted()).await;
        let report = sync(&client, &mut store).await;
        assert_eq!(report.compacted, 1);
        assert_eq!(server.state().deletions.len(), 1);
        assert!(server.state().records[&RECORD].deleted);
        assert!(store.mirror[&RECORD].compacted);
        assert_eq!(sync(&client, &mut store).await.compacted, 0, "once");

        // The change before the deletion still can't come back.
        let before = server.state().sealed_versions(RECORD)[0].clone();
        server.state().store(before);
        let report = sync(&client, &mut store).await;
        assert_eq!(report.refused, 1);
        assert_eq!(value(&store), None);
        assert!(server.state().records[&RECORD].deleted);
    }

    #[tokio::test]
    async fn recent_deletions_stay_sealed() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        set(&client, &mut store, "dark");
        sync(&client, &mut store).await;
        store.change(client.clock(), RECORD, None);
        sync(&client, &mut store).await;
        let report = sync(&client, &mut store).await;
        assert_eq!(report.compacted, 0);
        assert!(server.state().deletions.is_empty());
        assert_eq!(on_server(&client, &server).await.unwrap().1, deleted());
    }

    #[tokio::test]
    async fn deletions_wait_for_a_payment_like_changes() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        set(&client, &mut store, "dark");
        sync(&client, &mut store).await;

        server.state().payment_required = true;
        store.change(client.clock(), RECORD, None);
        let report = sync(&client, &mut store).await;
        assert!(report.payment_required);
        assert_eq!(report.pushed, 0);
        assert!(store.outbox[&RECORD].content.is_deleted(), "it waits");
        assert!(!server.state().records[&RECORD].deleted);

        server.state().payment_required = false;
        let report = sync(&client, &mut store).await;
        assert_eq!(report.pushed, 1);
        assert!(store.outbox.is_empty());
        assert_eq!(on_server(&client, &server).await.unwrap().1, deleted());
    }

    #[tokio::test]
    async fn a_newer_change_wins_over_an_older_deletion_here() {
        let server = FakeServer::start().await;
        let (client, mut store) = device(&server).await;
        set(&client, &mut store, "dark");
        sync(&client, &mut store).await;
        // Deleted here first, then changed by another member: in this store
        // the newer stamp wins, the deletion's too.
        store.change(client.clock(), RECORD, None);
        let change = from_another_member(&client, &server, Content::Entry(pref("light"))).await;
        sync(&client, &mut store).await;
        assert_eq!(value(&store).as_deref(), Some("light"));
        assert!(store.outbox.is_empty());
        assert_eq!(store.mirror[&RECORD].stamp, change);
    }
}
