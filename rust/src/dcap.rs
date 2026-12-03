//! Intel DCAP quote verification with Phala's `dcap-qvl` (SPEC §4).
//!
//! Collateral comes from Intel's own PCS by default (never a provider's PCCS). A collateral
//! fetch that fails on the network, with a 5xx or with a 429 is `verifier_unavailable`;
//! anything else that fails is a bad quote.

use crate::crypto::sha256_hex;
use crate::verifiers::{INTEL_PCS_URL, QuoteError, QuoteFacts};
use dcap_qvl::QuoteCollateralV3;
use dcap_qvl::collateral::CollateralClient;
use dcap_qvl::http::{HttpClient, HttpResponse};
use dcap_qvl::quote::{Quote, Report};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Intel DCAP verifier with a per-platform collateral cache.
pub struct DcapVerifier {
    pccs_url: String,
    collateral_ttl: Duration,
    http: reqwest::Client,
    cache: Mutex<HashMap<String, (Instant, Arc<QuoteCollateralV3>)>>,
    /// Cold misses wait here, so a burst fetches each platform's collateral once.
    fetching: tokio::sync::Mutex<()>,
}

impl Default for DcapVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl DcapVerifier {
    /// Intel PCS, collateral reused for one hour per platform.
    pub fn new() -> Self {
        Self::with_options(INTEL_PCS_URL, Duration::from_secs(3600))
    }

    /// `pccs_url`: a PCS/PCCS base URL. `collateral_ttl`: reuse per platform (zero disables).
    pub fn with_options(pccs_url: impl Into<String>, collateral_ttl: Duration) -> Self {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).build().expect("reqwest client builds");
        Self { pccs_url: pccs_url.into(), collateral_ttl, http, cache: Mutex::new(HashMap::new()), fetching: tokio::sync::Mutex::new(()) }
    }

    pub async fn verify(&self, quote_hex: &str) -> Result<QuoteFacts, QuoteError> {
        let bytes = hex::decode(crate::crypto::strip0x(quote_hex)).map_err(|_| QuoteError::Bad("the quote is not hex".into()))?;
        let quote = Quote::parse(&bytes).map_err(|e| QuoteError::Bad(format!("the quote does not parse: {e:#}")))?;
        let key = sha256_hex(quote.raw_cert_chain().map_err(|e| QuoteError::Bad(format!("{e:#}")))?);
        let cached = || {
            let cache = self.cache.lock().unwrap();
            cache.get(&key).filter(|(at, _)| at.elapsed() < self.collateral_ttl).map(|(_, c)| c.clone())
        };
        let mut fetching = None;
        if cached().is_none() {
            fetching = Some(self.fetching.lock().await);
        }
        let collateral = match cached() {
            Some(c) => c,
            None => {
                let unavailable = Arc::new(AtomicBool::new(false));
                let http = FlaggingHttp { client: self.http.clone(), unavailable: unavailable.clone() };
                let client: CollateralClient<dcap_qvl::configs::DefaultConfig, FlaggingHttp> =
                    CollateralClient::new(http, self.pccs_url.clone());
                match client.fetch(&bytes).await {
                    Ok(c) => {
                        let c = Arc::new(c);
                        if !self.collateral_ttl.is_zero() {
                            self.cache.lock().unwrap().insert(key, (Instant::now(), c.clone()));
                        }
                        c
                    }
                    Err(e) if unavailable.load(Ordering::SeqCst) => {
                        return Err(QuoteError::Unavailable(format!("Intel collateral unavailable: {e:#}")));
                    }
                    Err(e) => return Err(QuoteError::Bad(format!("collateral for this platform: {e:#}"))),
                }
            }
        };
        drop(fetching);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let verified = dcap_qvl::verify::verify(&bytes, &collateral, now).map_err(|e| QuoteError::Bad(format!("{e:#}")))?;
        let td = match &verified.report {
            Report::TD10(r) => r,
            Report::TD15(r) => &r.base,
            Report::TD15Ex(_) => match verified.report.as_td15() {
                Some(r) => &r.base,
                None => return Err(QuoteError::Bad("unsupported TD report layout".into())),
            },
            Report::SgxEnclave(_) => return Err(QuoteError::Bad("not a TDX TD report".into())),
        };
        Ok(QuoteFacts {
            tcb_status: verified.status.clone(),
            advisory_ids: verified.advisory_ids.clone(),
            debug_enabled: td.td_attributes[0] & 1 == 1,
            report_data: td.report_data.to_vec(),
            mr_td: td.mr_td.to_vec(),
            mr_config_id: td.mr_config_id.to_vec(),
            rt_mr3: td.rt_mr3.to_vec(),
        })
    }
}

/// dcap-qvl's transport, marking network failures, 5xx and 429 as "unavailable".
struct FlaggingHttp {
    client: reqwest::Client,
    unavailable: Arc<AtomicBool>,
}

impl HttpClient for FlaggingHttp {
    async fn get(&self, url: &str) -> anyhow::Result<HttpResponse> {
        let resp = match self.client.get(url).send().await {
            Ok(r) => r,
            Err(e) => {
                self.unavailable.store(true, Ordering::SeqCst);
                return Err(anyhow::Error::msg(format!("network error fetching {url}: {e}")));
            }
        };
        let status = resp.status().as_u16();
        if status >= 500 || status == 429 {
            self.unavailable.store(true, Ordering::SeqCst);
        }
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string())))
            .collect::<BTreeMap<_, _>>();
        let body = match resp.bytes().await {
            Ok(b) => b.to_vec(),
            Err(e) => {
                self.unavailable.store(true, Ordering::SeqCst);
                return Err(anyhow::Error::msg(format!("network error reading {url}: {e}")));
            }
        };
        Ok(HttpResponse { status, headers, body })
    }
}
