//! A sync server in memory, for tests. It keeps one group's chain and
//! records and answers the calls a sync makes as the reference server does.
//! Tests change what it holds to play a server that misbehaves: one that
//! deletes records itself, loses them, serves an older version again, or
//! turns devices away.

use flectar_mail_sync_proto::{Bytes, CommitRequest, CreateGroup, Record, SignedOp};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Default)]
pub(crate) struct FakeState {
    pub group_id: [u8; 16],
    pub ops: Vec<SignedOp>,
    /// The current version of each record, as reads serve it.
    pub records: BTreeMap<[u8; 16], Record>,
    /// Every version stored, oldest first, for a test to serve one again.
    pub history: Vec<Record>,
    pub high_seq: u64,
    /// The next read from a cursor above 0 answers `410 gone`.
    pub gone: bool,
    /// Logins answer this status and error code instead of a session.
    pub refuse_logins: Option<(u16, &'static str)>,
    /// The group must pay: a commit that stores a record answers `402`,
    /// while bare deletions still go through.
    pub payment_required: bool,
    /// Commits of bare deletions, as record id and seq.
    pub deletions: Vec<([u8; 16], u64)>,
}

impl FakeState {
    /// Store a version of a record at the group's next seq.
    pub fn store(&mut self, mut record: Record) -> u64 {
        self.high_seq += 1;
        record.seq = self.high_seq;
        let id = record.record_id.to_array().unwrap();
        self.records.insert(id, record.clone());
        self.history.push(record);
        self.high_seq
    }

    /// Delete a record with a bare tombstone, as the server's own decision.
    pub fn tombstone(&mut self, record_id: [u8; 16]) -> u64 {
        self.store(Record {
            record_id: Bytes::from(record_id),
            seq: 0,
            deleted: true,
            tag: None,
            epoch: None,
            nonce: None,
            ciphertext: None,
        })
    }

    /// The versions of a record that carried a payload, oldest first.
    pub fn sealed_versions(&self, record_id: [u8; 16]) -> Vec<Record> {
        self.history
            .iter()
            .filter(|record| record.record_id.as_slice() == record_id && !record.deleted)
            .cloned()
            .collect()
    }
}

pub(crate) struct FakeServer {
    pub url: String,
    state: Arc<Mutex<FakeState>>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeServer {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(FakeState::default()));
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let state = Arc::clone(&shared);
                tokio::spawn(async move {
                    let _ = serve(socket, &state).await;
                });
            }
        });
        Self { url, state, task }
    }

    pub fn state(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A client for the fake server. It installs ring as rustls's provider
/// first, as the app does: in a workspace that also builds the sync server,
/// reqwest uses rustls without choosing a provider.
pub(crate) fn http() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::new()
}

fn now_ms() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(elapsed.as_millis()).unwrap()
}

/// Read more of the request into `buffer`. Returns 0 once the peer closed.
async fn read_some(socket: &TcpStream, buffer: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut chunk = vec![0; 16 * 1024];
    loop {
        socket.readable().await?;
        match socket.try_read(&mut chunk) {
            Ok(read) => {
                buffer.extend_from_slice(&chunk[..read]);
                return Ok(read);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
}

async fn write_all(socket: &TcpStream, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        socket.writable().await?;
        match socket.try_write(data) {
            Ok(written) => data = &data[written..],
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Answer one request, then close the connection, as the answer says.
async fn serve(socket: TcpStream, state: &Mutex<FakeState>) -> std::io::Result<()> {
    let mut buffer = Vec::new();
    let head_end = loop {
        if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break at + 4;
        }
        if read_some(&socket, &mut buffer).await? == 0 {
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split(' ');
    let method = request_line.next().unwrap_or_default().to_owned();
    let target = request_line.next().unwrap_or_default().to_owned();
    let length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while buffer.len() < head_end + length {
        if read_some(&socket, &mut buffer).await? == 0 {
            return Ok(());
        }
    }
    let body = &buffer[head_end..head_end + length];
    let (status, answer) = {
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        route(&mut state, &method, &target, body)
    };
    let answer = serde_json::to_vec(&answer).unwrap();
    let head = format!(
        "HTTP/1.1 {status} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        if status < 300 { "OK" } else { "Error" },
        answer.len()
    );
    write_all(&socket, head.as_bytes()).await?;
    write_all(&socket, &answer).await
}

fn error(code: &str) -> Value {
    json!({"error": {"code": code, "message": code}})
}

fn route(state: &mut FakeState, method: &str, target: &str, body: &[u8]) -> (u16, Value) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let since = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("since="))
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, segments.as_slice()) {
        ("GET", ["v1", "info"]) => (
            200,
            json!({
                "server": "fake", "version": "0", "protocolMin": 1, "protocolMax": 1,
                "limits": {
                    "maxRecordBytes": 262_144, "maxBatchRecords": 1000,
                    "maxRequestBytes": 8_388_608, "maxGroupBytes": 67_108_864,
                    "maxPageRecords": 1000, "maxDevices": 25,
                },
            }),
        ),
        ("POST", ["v1", "groups"]) => {
            let request: CreateGroup = serde_json::from_slice(body).unwrap();
            state.group_id = flectar_mail_sync_crypto::Op::decode(request.op.as_slice())
                .unwrap()
                .group_id;
            state.ops = vec![SignedOp {
                index: 0,
                op: request.op,
                signatures: request.signatures,
            }];
            (
                201,
                json!({"groupId": Bytes::from(state.group_id), "highSeq": 0}),
            )
        }
        ("POST", ["v1", "auth", "challenge"]) => (
            200,
            json!({
                "challengeId": Bytes::from([0u8; 16]),
                "nonce": Bytes::from([0u8; 32]),
                "expiresAt": now_ms() + 120_000,
            }),
        ),
        ("POST", ["v1", "auth", "session"]) => match state.refuse_logins {
            Some((status, code)) => (status, error(code)),
            None => (
                200,
                json!({
                    "token": "token",
                    "expiresAt": now_ms() + 3_600_000,
                    "groupId": Bytes::from(state.group_id),
                }),
            ),
        },
        ("GET", ["v1", "groups", _, "ops"]) => {
            let from = usize::try_from(since).unwrap().min(state.ops.len());
            (200, json!({"ops": state.ops[from..], "more": false}))
        }
        ("GET", ["v1", "groups", _, "changes"]) => {
            if since > 0 && std::mem::take(&mut state.gone) {
                return (410, error("gone"));
            }
            let mut records: Vec<&Record> = state
                .records
                .values()
                .filter(|record| record.seq > since)
                .collect();
            records.sort_by_key(|record| record.seq);
            (
                200,
                json!({"records": records, "highSeq": state.high_seq, "more": false}),
            )
        }
        ("POST", ["v1", "groups", _, "commit"]) => {
            let request: CommitRequest = serde_json::from_slice(body).unwrap();
            if state.payment_required && request.items.iter().any(|item| !item.deleted) {
                return (402, error("payment_required"));
            }
            let current = |records: &BTreeMap<[u8; 16], Record>, id: &Bytes| {
                records
                    .get(&id.to_array::<16>().unwrap())
                    .map_or(0, |record| record.seq)
            };
            let conflicts: Vec<Value> = request
                .items
                .iter()
                .filter(|item| current(&state.records, &item.record_id) != item.expected_seq)
                .map(|item| {
                    json!({
                        "recordId": item.record_id,
                        "currentSeq": current(&state.records, &item.record_id),
                    })
                })
                .collect();
            if !conflicts.is_empty() {
                let mut answer = error("conflict");
                answer["conflicts"] = json!(conflicts);
                return (409, answer);
            }
            let mut results = Vec::new();
            for item in request.items {
                let id = item.record_id.to_array::<16>().unwrap();
                let seq = state.store(Record {
                    record_id: item.record_id.clone(),
                    seq: 0,
                    deleted: item.deleted,
                    tag: item.tag,
                    epoch: item.epoch,
                    nonce: item.nonce,
                    ciphertext: item.ciphertext,
                });
                if item.deleted {
                    state.deletions.push((id, seq));
                }
                results.push(json!({"recordId": item.record_id, "seq": seq}));
            }
            (200, json!({"highSeq": state.high_seq, "results": results}))
        }
        _ => (404, error("not_found")),
    }
}
