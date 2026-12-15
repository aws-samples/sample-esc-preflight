//! Data snapshots: `--data-out` keeps every public response a run fetched, `--data`
//! answers a later run from them instead of the network.
//!
//! The snapshot holds the responses as they came, keyed by method, URL and request
//! body, so a run from it reads exactly what the run that wrote it read. A request
//! the snapshot has no response for fails the run: the snapshot does not cover that
//! input or target. Live mode's account reads never go through here.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::error::{Result, ScanError};

/// Version of the snapshot file; a run refuses a snapshot of another version.
pub const VERSION: u32 = 1;
/// The largest snapshot read; one with China's schema bundles is about 30 MB.
const MAX_BYTES: u64 = 256 << 20;

#[derive(Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub snapshot_version: u32,
    pub tool_version: String,
    /// When the first response was fetched; reports from the snapshot say this time.
    pub fetched_at: String,
    /// The Regions the run read data for.
    pub regions: Vec<String>,
    pub responses: Vec<Response>,
}

/// One response as fetched. `text` holds a UTF-8 body, `base64` any other body, and
/// `error` a request that failed, so a run from the snapshot fails it the same way.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub method: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<serde_json::Value>,
    pub fetched_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

enum Tape {
    Record(Mutex<Vec<Response>>),
    Replay {
        by_key: BTreeMap<String, Response>,
        fetched_at: String,
        path: String,
    },
}

static TAPE: OnceLock<Tape> = OnceLock::new();

fn key(method: &str, url: &str, body: Option<&serde_json::Value>) -> String {
    let body = body.map(ToString::to_string).unwrap_or_default();
    format!("{method} {url}\n{body}")
}

/// Records every response of this process for [`write`].
pub fn record() {
    let _ = TAPE.set(Tape::Record(Mutex::new(Vec::new())));
}

/// Answers every request of this process from the snapshot at `path`, written for
/// `regions`.
pub fn replay(path: &std::path::Path, regions: &[&str]) -> Result<()> {
    let shown = path.display().to_string();
    let text = crate::reader::read_bounded(path, MAX_BYTES)?;
    let s: Snapshot = serde_json::from_str(&text)
        .map_err(|e| ScanError::Input(format!("{shown} is not a data snapshot: {e}")))?;
    if s.snapshot_version != VERSION {
        return Err(ScanError::Input(format!(
            "{shown} is a version {} snapshot; this release reads version {VERSION}, so write a new one with --data-out",
            s.snapshot_version
        )));
    }
    if let Some(r) = regions.iter().find(|r| !s.regions.iter().any(|x| x == *r)) {
        return Err(ScanError::Input(format!(
            "{shown} holds data for {}, not {r}; write one for {r} with --data-out",
            s.regions.join(", ")
        )));
    }
    let by_key = s
        .responses
        .into_iter()
        .map(|r| (key(&r.method, &r.url, r.body.as_ref()), r))
        .collect();
    let _ = TAPE.set(Tape::Replay {
        by_key,
        fetched_at: s.fetched_at,
        path: shown,
    });
    Ok(())
}

/// The snapshot this process runs from, as named.
pub fn path() -> Option<String> {
    match TAPE.get()? {
        Tape::Replay { path, .. } => Some(path.clone()),
        Tape::Record(_) => None,
    }
}

/// When the data was fetched, for a run from a snapshot.
pub fn fetched_at() -> Option<String> {
    match TAPE.get()? {
        Tape::Replay { fetched_at, .. } => Some(fetched_at.clone()),
        Tape::Record(_) => None,
    }
}

/// The recorded response, when this process runs from a snapshot.
pub(super) fn lookup(
    method: &str,
    url: &str,
    body: Option<&serde_json::Value>,
) -> Option<Result<Vec<u8>>> {
    let Tape::Replay { by_key, path, .. } = TAPE.get()? else {
        return None;
    };
    Some(match by_key.get(&key(method, url, body)) {
        None => Err(ScanError::Input(format!(
            "{path} has no response for {method} {url}: it was written for other inputs or options; scan without --data, or write a snapshot that covers this input with --data-out"
        ))),
        Some(r) => match (&r.error, &r.text, &r.base64) {
            (Some(e), ..) => Err(ScanError::DataSource(e.clone())),
            (None, Some(t), _) => Ok(t.clone().into_bytes()),
            (None, None, Some(b)) => decode(b).ok_or_else(|| {
                ScanError::Input(format!("{path}: the body of {url} is not valid base64"))
            }),
            (None, None, None) => Ok(Vec::new()),
        },
    })
}

/// Keeps the outcome of a request, when this process records.
pub(super) fn keep(
    method: &str,
    url: &str,
    body: Option<&serde_json::Value>,
    got: &Result<Vec<u8>>,
) {
    let Some(Tape::Record(v)) = TAPE.get() else {
        return;
    };
    let mut r = Response {
        method: method.into(),
        url: url.into(),
        body: body.cloned(),
        fetched_at: crate::report::now_utc(),
        text: None,
        base64: None,
        error: None,
    };
    match got {
        Ok(b) => match std::str::from_utf8(b) {
            Ok(t) => r.text = Some(t.to_string()),
            Err(_) => r.base64 = Some(encode(b)),
        },
        Err(e) => r.error = Some(e.to_string()),
    }
    v.lock().expect("snapshot lock").push(r);
}

/// The snapshot of what this process recorded, for the Regions it read.
pub fn snapshot_json(regions: &[&str]) -> Option<String> {
    let Some(Tape::Record(v)) = TAPE.get() else {
        return None;
    };
    let mut responses = v.lock().expect("snapshot lock").clone();
    // One response per request, in a stable order.
    responses.sort_by(|a, b| {
        key(&a.method, &a.url, a.body.as_ref()).cmp(&key(&b.method, &b.url, b.body.as_ref()))
    });
    responses.dedup_by(|a, b| {
        key(&a.method, &a.url, a.body.as_ref()) == key(&b.method, &b.url, b.body.as_ref())
    });
    let fetched_at = responses
        .iter()
        .map(|r| r.fetched_at.clone())
        .min()
        .unwrap_or_else(crate::report::now_utc);
    let s = Snapshot {
        snapshot_version: VERSION,
        tool_version: env!("CARGO_PKG_VERSION").into(),
        fetched_at,
        regions: regions.iter().map(|r| r.to_string()).collect(),
        responses,
    };
    Some(serde_json::to_string(&s).expect("a snapshot serializes"))
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut n, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = ALPHABET.iter().position(|&a| a == c)?;
        n = (n << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips() {
        for b in [
            &b""[..],
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0, 255, 128, 7],
        ] {
            assert_eq!(decode(&encode(b)).unwrap(), b);
        }
        assert_eq!(encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode(b"fo"), "Zm8=");
        assert!(decode("Zm9v!").is_none());
    }

    #[test]
    fn a_request_is_keyed_by_method_url_and_body() {
        let body = serde_json::json!({"b": 1, "a": [2]});
        assert_eq!(
            key("POST", "https://example.com/", Some(&body)),
            key(
                "POST",
                "https://example.com/",
                Some(&serde_json::json!({"a": [2], "b": 1}))
            )
        );
        assert_ne!(
            key("GET", "https://example.com/", None),
            key("POST", "https://example.com/", None)
        );
    }
}
