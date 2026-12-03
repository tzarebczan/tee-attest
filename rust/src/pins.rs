//! Which measured software is acceptable (SPEC §6). Three sources, combinable, in this order:
//!   allow   published values you reviewed
//!   pins    trust on first use: what the first passing check saw, then firm
//!   decide  your own callback, with the final say
//! A deployment that matches none is rejected with `measurements_changed` until accepted.

use crate::enclave::{Measurements, Role};
use async_trait::async_trait;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub mr_td: String,
    pub compose_hash: String,
    pub os_image_hash: String,
    pub pinned_at: String,
}

#[async_trait]
pub trait PinStore: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<Vec<Pin>>, String>;
    async fn set(&self, key: &str, pins: Vec<Pin>) -> Result<(), String>;
}

/// Pins held in memory (they protect one process's lifetime).
#[derive(Default)]
pub struct MemoryPins {
    pins: Mutex<HashMap<String, Vec<Pin>>>,
}

impl MemoryPins {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(initial: HashMap<String, Vec<Pin>>) -> Self {
        Self { pins: Mutex::new(initial) }
    }

    pub fn snapshot(&self) -> HashMap<String, Vec<Pin>> {
        self.pins.lock().unwrap().clone()
    }
}

#[async_trait]
impl PinStore for MemoryPins {
    async fn get(&self, key: &str) -> Result<Option<Vec<Pin>>, String> {
        Ok(self.pins.lock().unwrap().get(key).cloned())
    }
    async fn set(&self, key: &str, pins: Vec<Pin>) -> Result<(), String> {
        self.pins.lock().unwrap().insert(key.to_string(), pins);
        Ok(())
    }
}

/// Pins in a JSON file (`{ key: [pin, ...] }`, snake_case fields as SPEC §6; camelCase is read too).
/// A corrupt file is an error, never "no pins". Writes are atomic (temp file + rename).
pub struct FilePins {
    path: PathBuf,
    lock: tokio::sync::Mutex<()>,
}

#[derive(Serialize, Deserialize)]
struct FilePin {
    #[serde(alias = "mrTd")]
    mr_td: String,
    #[serde(alias = "composeHash")]
    compose_hash: String,
    #[serde(alias = "osImageHash")]
    os_image_hash: String,
    #[serde(alias = "pinnedAt")]
    pinned_at: String,
}

impl FilePins {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), lock: tokio::sync::Mutex::new(()) }
    }

    async fn load(&self) -> Result<BTreeMap<String, Vec<Pin>>, String> {
        let text = match tokio::fs::read_to_string(&self.path).await {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(format!("pin file {} cannot be read: {e}", self.path.display())),
        };
        let parsed: BTreeMap<String, Vec<FilePin>> = serde_json::from_str(&text)
            .map_err(|e| format!("pin file {} is malformed ({e}); fix or remove it deliberately", self.path.display()))?;
        Ok(parsed
            .into_iter()
            .map(|(k, v)| {
                let pins = v
                    .into_iter()
                    .map(|p| Pin { mr_td: p.mr_td, compose_hash: p.compose_hash, os_image_hash: p.os_image_hash, pinned_at: p.pinned_at })
                    .collect();
                (k, pins)
            })
            .collect())
    }
}

#[async_trait]
impl PinStore for FilePins {
    async fn get(&self, key: &str) -> Result<Option<Vec<Pin>>, String> {
        let _guard = self.lock.lock().await;
        Ok(self.load().await?.get(key).cloned())
    }

    async fn set(&self, key: &str, pins: Vec<Pin>) -> Result<(), String> {
        let _guard = self.lock.lock().await;
        let mut all = self.load().await?;
        all.insert(key.to_string(), pins);
        let out: BTreeMap<&String, Vec<FilePin>> = all
            .iter()
            .map(|(k, v)| {
                let pins = v
                    .iter()
                    .map(|p| FilePin {
                        mr_td: p.mr_td.clone(),
                        compose_hash: p.compose_hash.clone(),
                        os_image_hash: p.os_image_hash.clone(),
                        pinned_at: p.pinned_at.clone(),
                    })
                    .collect();
                (k, pins)
            })
            .collect();
        let text = format!("{}\n", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(dir).await.map_err(|e| e.to_string())?;
        }
        let tmp = self.path.with_extension("tmp");
        tokio::fs::write(&tmp, text).await.map_err(|e| e.to_string())?;
        tokio::fs::rename(&tmp, &self.path).await.map_err(|e| e.to_string())
    }
}

/// One allowlist rule; fields left `None` match anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowRule {
    pub mr_td: Option<String>,
    pub compose_hash: Option<String>,
    pub os_image_hash: Option<String>,
}

/// What the `decide` callback is shown.
#[derive(Debug, Clone)]
pub struct DecideInput {
    pub provider: String,
    pub model: String,
    pub role: Role,
    pub measurements: Measurements,
    pub first_use: bool,
}

/// The final-say callback. `Ok(false)` or `Err(reason)` rejects.
pub type Decide = Arc<dyn Fn(DecideInput) -> BoxFuture<'static, Result<bool, String>> + Send + Sync>;

/// Where pins are kept.
#[derive(Clone, Default)]
pub enum PinsSetting {
    /// In-memory pins owned by the attestor (default).
    #[default]
    Memory,
    /// No trust-on-first-use.
    Off,
    Store(Arc<dyn PinStore>),
}

#[derive(Clone, Default)]
pub struct MeasurementPolicy {
    pub allow: Option<Vec<AllowRule>>,
    pub pins: PinsSetting,
    /// Pin new measurements instead of rejecting them. Set once, after reviewing a change.
    pub accept_new: bool,
    pub decide: Option<Decide>,
}

impl MeasurementPolicy {
    /// A synchronous `decide` callback.
    pub fn decide_with(mut self, f: impl Fn(&DecideInput) -> bool + Send + Sync + 'static) -> Self {
        let f = Arc::new(f);
        self.decide = Some(Arc::new(move |input| {
            let ok = f(&input);
            Box::pin(async move { Ok(ok) })
        }));
        self
    }
}

pub fn pin_key(provider: &str, role: Role, model: &str) -> String {
    format!("{provider}:{}:{model}", role.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasurementVerdict {
    pub ok: bool,
    pub detail: String,
}

fn same(pin: &Pin, m: &Measurements) -> bool {
    pin.mr_td == m.mr_td && pin.compose_hash == m.compose_hash && pin.os_image_hash == m.os_image_hash
}

fn matches_allow(rule: &AllowRule, m: &Measurements) -> bool {
    rule.mr_td.as_ref().is_none_or(|v| *v == m.mr_td)
        && rule.compose_hash.as_ref().is_none_or(|v| *v == m.compose_hash)
        && rule.os_image_hash.as_ref().is_none_or(|v| *v == m.os_image_hash)
}

fn short(s: &str) -> &str {
    &s[..s.len().min(16)]
}

/// Judge every passing enclave of one attestation. Enclaves of one model need not run the same
/// build, so the first check pins every build it sees. Pins are written only when every judged
/// enclave is acceptable.
pub async fn judge_measurements(
    policy: &MeasurementPolicy,
    store: Option<&dyn PinStore>,
    provider: &str,
    model: &str,
    enclaves: &[(Role, Measurements)],
) -> Result<Vec<MeasurementVerdict>, String> {
    let now = || chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut loaded: HashMap<String, Vec<Pin>> = HashMap::new();
    let mut first_use: HashSet<String> = HashSet::new();
    let mut changed: Vec<String> = Vec::new();
    let mut verdicts = Vec::new();
    for (role, m) in enclaves {
        if let Some(allow) = &policy.allow {
            if !allow.iter().any(|r| matches_allow(r, m)) {
                verdicts.push(MeasurementVerdict {
                    ok: false,
                    detail: format!("measurements (compose {}…) are not on the allowlist", short(&m.compose_hash)),
                });
                continue;
            }
        }
        let mut detail = if policy.allow.is_some() { "on the allowlist" } else { "accepted" }.to_string();
        let mut ok = true;
        if let Some(store) = store {
            let key = pin_key(provider, *role, model);
            if !loaded.contains_key(&key) {
                let existing = store.get(&key).await?;
                if existing.is_none() {
                    first_use.insert(key.clone());
                }
                loaded.insert(key.clone(), existing.unwrap_or_default());
            }
            let list = loaded.get_mut(&key).expect("loaded above");
            if list.iter().any(|p| same(p, m)) {
                detail = "matches pinned measurements".into();
            } else if first_use.contains(&key) || policy.accept_new {
                list.push(Pin {
                    mr_td: m.mr_td.clone(),
                    compose_hash: m.compose_hash.clone(),
                    os_image_hash: m.os_image_hash.clone(),
                    pinned_at: now(),
                });
                if !changed.contains(&key) {
                    changed.push(key.clone());
                }
                detail =
                    if first_use.contains(&key) { "first use: measurements pinned" } else { "new measurements accepted and pinned" }.into();
            } else {
                ok = false;
                detail =
                    format!("the deployment changed since it was pinned (compose {}…); review it, then accept", short(&m.compose_hash));
            }
        }
        if ok {
            if let Some(decide) = &policy.decide {
                let input = DecideInput {
                    provider: provider.into(),
                    model: model.into(),
                    role: *role,
                    measurements: m.clone(),
                    first_use: !first_use.is_empty(),
                };
                match decide(input).await {
                    Ok(true) => {}
                    Ok(false) => {
                        ok = false;
                        detail = "refused by the measurement callback".into();
                    }
                    Err(e) => {
                        ok = false;
                        detail = format!("refused by the measurement callback: {e}");
                    }
                }
            }
        }
        verdicts.push(MeasurementVerdict { ok, detail });
    }
    if let Some(store) = store {
        if verdicts.iter().all(|v| v.ok) {
            for key in changed {
                store.set(&key, loaded.remove(&key).unwrap_or_default()).await?;
            }
        }
    }
    Ok(verdicts)
}
