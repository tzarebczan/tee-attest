//! Which measured software is acceptable (SPEC §6). Three sources, combinable, in this order:
//!   allow   published values you reviewed
//!   pins    trust on first use: what the first passing check saw, then firm
//!   decide  your own callback, with the final say
//! A deployment that matches none is rejected with `measurements_changed` until accepted.

use crate::enclave::{Measurements, Role, short_hex};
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
/// A corrupt file is an error, never "no pins". Writes are atomic: a uniquely named sibling temp
/// file, then a rename over the target.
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

    /// A sibling of the target no other writer will pick: `.{name}.{pid}.{random}.tmp`.
    fn temp_path(&self) -> PathBuf {
        let name = self.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "pins".into());
        let unique = &crate::crypto::fresh_nonce()[..16];
        self.path.with_file_name(format!(".{name}.{}.{unique}.tmp", std::process::id()))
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
        let tmp = self.temp_path();
        if let Err(e) = tokio::fs::write(&tmp, text).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(format!("pin file {} cannot be written: {e}", self.path.display()));
        }
        if let Err(e) = tokio::fs::rename(&tmp, &self.path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(format!("pin file {} cannot be replaced: {e}", self.path.display()));
        }
        Ok(())
    }
}

/// One allowlist rule; fields left `None` match anything. A field never matches an empty
/// (unmeasured) value, and a rule with no fields is refused when the attestor is built.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowRule {
    pub mr_td: Option<String>,
    pub compose_hash: Option<String>,
    pub os_image_hash: Option<String>,
}

impl AllowRule {
    pub fn is_empty(&self) -> bool {
        self.mr_td.is_none() && self.compose_hash.is_none() && self.os_image_hash.is_none()
    }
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
    /// Refuse a policy that cannot mean what it says (`unsupported_request`): an allowlist rule
    /// with no fields would match anything.
    pub fn validate(&self) -> Result<(), crate::error::Error> {
        if self.allow.as_ref().is_some_and(|rules| rules.iter().any(AllowRule::is_empty)) {
            return Err(crate::error::Error::UnsupportedRequest("an allowlist rule must name at least one measurement".into()));
        }
        Ok(())
    }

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

/// A rule field matches only a measured (non-empty) value equal to it (hex compared without `0x`, any case).
fn field_matches(rule: &Option<String>, measured: &str) -> bool {
    match rule {
        None => true,
        Some(v) => !measured.is_empty() && crate::crypto::strip0x(v) == crate::crypto::strip0x(measured),
    }
}

fn matches_allow(rule: &AllowRule, m: &Measurements) -> bool {
    !rule.is_empty()
        && field_matches(&rule.mr_td, &m.mr_td)
        && field_matches(&rule.compose_hash, &m.compose_hash)
        && field_matches(&rule.os_image_hash, &m.os_image_hash)
}

/// Judging and writing pins is one step per process (SPEC §6), so two concurrent first uses
/// cannot both pin, and no accepted update is lost.
static PIN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Hold this while judging measurements and committing the result.
pub async fn pin_lock() -> tokio::sync::MutexGuard<'static, ()> {
    PIN_LOCK.lock().await
}

/// Pin lists to write once the whole attestation is accepted.
#[derive(Debug, Clone, Default)]
pub struct PendingPins {
    writes: Vec<(String, Vec<Pin>)>,
}

impl PendingPins {
    pub fn is_empty(&self) -> bool {
        self.writes.is_empty()
    }

    /// Write the judged pin lists. Call only for an accepted attestation, under [`pin_lock`].
    pub async fn commit(self, store: &dyn PinStore) -> Result<(), String> {
        for (key, pins) in self.writes {
            store.set(&key, pins).await?;
        }
        Ok(())
    }
}

/// Judge every passing enclave of one attestation without writing anything. Enclaves of one
/// model need not run the same build, so the first check pins every build it sees. "First use"
/// is decided per pin key. Call under [`pin_lock`] and commit the returned pins only when the
/// whole attestation is accepted.
pub async fn judge(
    policy: &MeasurementPolicy,
    store: Option<&dyn PinStore>,
    provider: &str,
    model: &str,
    enclaves: &[(Role, Measurements)],
) -> Result<(Vec<MeasurementVerdict>, PendingPins), String> {
    let now = || chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut loaded: HashMap<String, Vec<Pin>> = HashMap::new();
    let mut first_use: HashSet<String> = HashSet::new();
    let mut changed: Vec<String> = Vec::new();
    let mut verdicts = Vec::new();
    for (role, m) in enclaves {
        let key = pin_key(provider, *role, model);
        if let Some(allow) = &policy.allow
            && !allow.iter().any(|r| matches_allow(r, m))
        {
            verdicts.push(MeasurementVerdict {
                ok: false,
                detail: format!(
                    "measurements (mr_td {}, compose {}, os image {}) are not on the allowlist",
                    short_hex(&m.mr_td),
                    short_hex(&m.compose_hash),
                    short_hex(&m.os_image_hash)
                ),
            });
            continue;
        }
        let mut detail = if policy.allow.is_some() { "on the allowlist" } else { "accepted" }.to_string();
        let mut ok = true;
        if let Some(store) = store {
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
                    format!("the deployment changed since it was pinned (compose {}); review it, then accept", short_hex(&m.compose_hash));
            }
        }
        if ok && let Some(decide) = &policy.decide {
            let input = DecideInput {
                provider: provider.into(),
                model: model.into(),
                role: *role,
                measurements: m.clone(),
                first_use: first_use.contains(&key),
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
        verdicts.push(MeasurementVerdict { ok, detail });
    }
    let writes = changed.into_iter().map(|k| (k.clone(), loaded.remove(&k).unwrap_or_default())).collect();
    Ok((verdicts, PendingPins { writes }))
}

/// Judge and, when every judged enclave is acceptable, write the pins: [`judge`] then
/// [`PendingPins::commit`] under [`pin_lock`]. The attestor uses the two halves, so that it
/// writes only when the whole attestation (gateway included) is accepted.
pub async fn judge_measurements(
    policy: &MeasurementPolicy,
    store: Option<&dyn PinStore>,
    provider: &str,
    model: &str,
    enclaves: &[(Role, Measurements)],
) -> Result<Vec<MeasurementVerdict>, String> {
    let _guard = pin_lock().await;
    let (verdicts, pending) = judge(policy, store, provider, model, enclaves).await?;
    if let Some(store) = store
        && verdicts.iter().all(|v| v.ok)
    {
        pending.commit(store).await?;
    }
    Ok(verdicts)
}
