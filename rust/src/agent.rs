//! The agent: capture -> normalize -> dedup -> analyze -> audit -> popup.
//!
//! SRS refs: §3.2 data flow, FR-AN-*, FR-DC-*, FR-UI-*, FR-EH-*, FR-CF-*.

use crate::capture::{CaptureEvent, Channel, ClipboardChannel, SpoolChannel};
use crate::client::EndpointClient;
use crate::config::Config;
use crate::notify::{always_alert, Notifier};
use crate::store::{now_secs, ObservationRecord, Store};
use crate::urlutil;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct Outcome {
    pub observation: Value,
    pub verdict: Option<Value>,
    pub disposition: String,
    pub error: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub events: u64,
    pub urls_extracted: u64,
    pub analyzed: u64,
    pub cache_hits: u64,
    pub deduplicated: u64,
    pub invalid: u64,
    pub queued: u64,
    pub popups: u64,
}

/// RFC 3339 / ISO 8601 UTC timestamp with millisecond precision.
pub fn iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    iso8601_from_secs(secs)
}

pub fn iso8601_from_secs(secs: f64) -> String {
    let total = secs as i64;
    let millis = ((secs - total as f64) * 1000.0).round().clamp(0.0, 999.0) as u32;
    let days = total.div_euclid(86_400);
    let sod = total.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Howard Hinnant's days-from-civil inverse.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn os_tag() -> String {
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
}

pub struct Agent {
    cfg: Config,
    pub store: Store,
    pub client: EndpointClient,
    notifier: Notifier,
    channels: Vec<Box<dyn Channel>>,
    device_id: String,
    seen: HashMap<String, f64>,
    dedup_window: f64,
    store_full_urls: bool,
    threshold: String,
    /// Enforcement (opt-in). See `crate::enforcement` for the scope limit.
    blocklist: crate::enforcement::Blocklist,
    enforcement_enabled: bool,
    block_action: String,
    block_categories: Vec<String>,
    popup_on_block: bool,
    retention_days: i64,
    max_entries: i64,
    last_maintenance: Instant,
    started: Instant,
    /// When true, popups render inline instead of on a worker thread.
    pub sync_popups: bool,
    /// When false, verdicts are audited but never rendered.
    pub popups_enabled: bool,
    /// config.toml location, watched so the settings page takes effect live.
    config_path: Option<std::path::PathBuf>,
    config_mtime: Option<SystemTime>,
    pub stats: Stats,
}

impl Agent {
    pub fn new(cfg: Config, store: Store, channels: Vec<Box<dyn Channel>>) -> Self {
        let device_id = store.device_id();
        let client = EndpointClient::new(&cfg);
        let notifier = Notifier::new(&cfg);
        Self {
            dedup_window: cfg.dedup.window_seconds,
            store_full_urls: cfg.privacy.store_full_urls_locally,
            blocklist: {
                let mut bl = crate::enforcement::Blocklist::load(
                    crate::enforcement::Blocklist::default_path(),
                );
                // Seed the user's always-block list, persisting only on change.
                let mut changed = false;
                for domain in &cfg.enforcement.custom_blocklist {
                    if bl.add(domain, "custom") {
                        changed = true;
                    }
                }
                // Sink the DoH providers too, so the bypass stays closed across
                // restarts rather than only until someone re-syncs.
                if cfg.enforcement.sink_doh_providers {
                    for provider in crate::doh::DOH_PROVIDERS {
                        if bl.add(provider, "doh") {
                            changed = true;
                        }
                    }
                }
                if changed {
                    if let Err(e) = bl.save() {
                        crate::log_warn!("agent", "could not save blocklist: {e}");
                    }
                }
                bl
            },
            enforcement_enabled: cfg.enforcement.enabled,
            block_action: cfg.enforcement.action.clone(),
            block_categories: cfg.enforcement.block_categories.clone(),
            popup_on_block: cfg.enforcement.popup_on_block,
            threshold: cfg.presentation.threshold.clone(),
            retention_days: cfg.storage.retention_days,
            max_entries: cfg.storage.max_entries,
            cfg,
            store,
            client,
            notifier,
            channels,
            device_id,
            seen: HashMap::new(),
            last_maintenance: Instant::now(),
            started: Instant::now(),
            sync_popups: false,
            popups_enabled: true,
            config_path: None,
            config_mtime: None,
            stats: Stats::default(),
        }
    }

    /// Build the default channel set from config (FR-CF-02).
    pub fn default_channels(cfg: &Config) -> Vec<Box<dyn Channel>> {
        let mut channels: Vec<Box<dyn Channel>> = Vec::new();
        if cfg.channels.clipboard.enabled {
            if let Some(backend) = crate::capture::platform_backend() {
                channels.push(Box::new(ClipboardChannel::new(
                    backend,
                    cfg.channels.clipboard.max_content_bytes,
                    cfg.channels.clipboard.poll_interval_ms,
                    cfg.channels.clipboard.excluded_apps.clone(),
                )));
            } else {
                crate::log_warn!("agent", "no clipboard backend for this platform");
            }
        }
        // SRS FR-NW-08: the network channel is independently toggleable, and
        // off by default because it reports hosts only (TLS hides the URL).
        if cfg.channels.network.enabled {
            channels.push(Box::new(crate::capture::netstat::NetstatChannel::new(
                cfg.channels.network.poll_interval_ms,
                cfg.channels.network.exclude_processes.clone(),
                cfg.channels.network.exclude_hosts.clone(),
            )));
        }
        // SRS FR-NA-03/06: allowlist-only, and inert with an empty allowlist.
        if cfg.channels.native.enabled && !cfg.channels.native.allowlist.is_empty() {
            channels.push(Box::new(
                crate::capture::native_apps::NativeAppChannel::new(
                    cfg.channels.native.allowlist.clone(),
                ),
            ));
        }
        // The spool channel is always present: it is the ingest path for the
        // browser native-messaging host, for tests, and for manual injection.
        channels.push(Box::new(SpoolChannel::new(
            crate::capture::default_spool_path(),
        )));
        channels
    }

    pub fn new_default(cfg: Config, store: Store) -> Self {
        let channels = Self::default_channels(&cfg);
        Self::new(cfg, store, channels)
    }

    pub fn start(&mut self) {
        for c in self.channels.iter_mut() {
            c.start();
        }
        crate::log_info!(
            "agent",
            "started (device {}, endpoint {}{})",
            &self.device_id[..8.min(self.device_id.len())],
            if self.client.base_url().is_empty() {
                "<none>"
            } else {
                self.client.base_url()
            },
            if self.cfg.agent.dry_run {
                ", DRY RUN"
            } else {
                ""
            }
        );
    }

    pub fn stop(&mut self) {
        for c in self.channels.iter_mut() {
            c.stop();
        }
        crate::log_info!("agent", "stopped");
    }

    pub fn channel_names(&self) -> Vec<&'static str> {
        self.channels.iter().map(|c| c.name()).collect()
    }

    // ------------------------------------------------------------------ //
    // Dedup
    // ------------------------------------------------------------------ //
    fn is_duplicate(&mut self, key: &str) -> bool {
        let now = now_secs();
        if self.seen.len() > 8192 {
            let window = self.dedup_window;
            self.seen.retain(|_, t| now - *t < window);
        }
        if let Some(last) = self.seen.get(key) {
            if now - *last < self.dedup_window {
                return true;
            }
        }
        self.seen.insert(key.to_string(), now);
        false
    }

    // ------------------------------------------------------------------ //
    // Observation construction
    // ------------------------------------------------------------------ //
    fn build_observation(
        &self,
        event: &CaptureEvent,
        effective_url: &str,
        target_url: &str,
        raw_observed: &str,
    ) -> (Value, Value) {
        let r = urlutil::redact(
            target_url,
            &self.cfg.privacy.extra_sensitive_params,
            &self.cfg.privacy.extra_tracking_params,
            self.cfg.privacy.strip_tracking_params,
        );
        // Flags come from the URL *as observed*: canonicalize() punycodes the
        // host, which would erase the mixed-script evidence that
        // `mixed_script_host` exists to report.
        let scheme_omitted = !raw_observed.to_ascii_lowercase().starts_with("http://")
            && !raw_observed.to_ascii_lowercase().starts_with("https://");
        let mut flags = urlutil::flags_for(raw_observed, scheme_omitted);
        if event.host_only && !flags.iter().any(|f| f == "host_only") {
            flags.push("host_only".to_string());
        }

        let observation_id = uuid::Uuid::new_v4().to_string();
        let event_id = uuid::Uuid::new_v4().to_string();
        let mut context = serde_json::Map::new();
        if !event.source_app.is_empty() {
            context.insert("source_app".into(), json!(event.source_app));
        }
        if !event.source_app_id.is_empty() {
            context.insert("source_app_id".into(), json!(event.source_app_id));
        }
        if !event.window_title.is_empty() {
            context.insert("window_title".into(), json!(event.window_title));
        }
        if target_url != effective_url {
            context.insert("outer_url".into(), json!(effective_url));
        }

        let payload = json!({
            "event_id": event_id,
            "observation_id": observation_id,
            "url": r.url,
            // SECURITY: derived from the REDACTED url. Using the raw observed
            // text here would re-introduce every secret redact() just stripped.
            "url_display": urlutil::short_display(&r.url, 200),
            "observed_at": iso8601_now(),
            "source": event.source,
            "attribution": event.attribution,
            "context": Value::Object(context),
            "flags": flags,
            "redaction": {"applied": r.applied, "stripped_params": r.stripped},
            "client": {
                "version": env!("CARGO_PKG_VERSION"),
                "contract_version": "1.0",
                "os": os_tag(),
                "device_id": self.device_id,
            },
        });

        let hash = urlutil::url_hash(&r.url, "");
        let view = json!({
            "observation_id": payload["observation_id"],
            "event_id": payload["event_id"],
            "url": r.url,
            "url_display": payload["url_display"],
            "host": urlutil::host_of(target_url),
            "source": event.source,
            "source_app": event.source_app,
            "attribution": event.attribution,
            "observed_at": now_secs(),
            "url_hash": hash,
            "stripped_params": payload["redaction"]["stripped_params"],
        });
        (payload, view)
    }

    // ------------------------------------------------------------------ //
    // Core pipeline
    // ------------------------------------------------------------------ //
    pub fn process_text(&mut self, text: &str, source: &str) -> Vec<Outcome> {
        let event = CaptureEvent::new(text, source);
        self.handle_event(&event)
    }

    pub fn handle_event(&mut self, event: &CaptureEvent) -> Vec<Outcome> {
        self.stats.events += 1;

        // A host-only observation (network channel) has no URL to extract.
        if event.host_only {
            let host = event.text.trim().trim_end_matches('.').to_string();
            if host.is_empty() {
                self.stats.invalid += 1;
                return Vec::new();
            }
            let canonical = urlutil::canonicalize(&format!("https://{host}/"));
            if canonical.is_empty() || !urlutil::is_http_url(&canonical) {
                self.stats.invalid += 1;
                return Vec::new();
            }
            self.stats.urls_extracted += 1;
            return vec![self.analyze_one(&canonical, &host, event)];
        }

        let urls = urlutil::extract_urls(&event.text);
        if urls.is_empty() {
            self.stats.invalid += 1;
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut seen_in_event: Vec<String> = Vec::new();
        for raw in urls {
            let canonical = urlutil::canonicalize(&raw);
            if canonical.is_empty() || !urlutil::is_http_url(&canonical) {
                self.stats.invalid += 1;
                continue;
            }
            if seen_in_event.contains(&canonical) {
                continue;
            }
            seen_in_event.push(canonical.clone());
            self.stats.urls_extracted += 1;
            out.push(self.analyze_one(&canonical, &raw, event));
        }
        out
    }

    fn analyze_one(&mut self, canonical: &str, raw: &str, event: &CaptureEvent) -> Outcome {
        // FR-NM-06: the inner target is what the user actually lands on.
        let inner = urlutil::unwrap_redirector(canonical);
        let target = inner.clone().unwrap_or_else(|| canonical.to_string());
        let (payload, view) = self.build_observation(event, canonical, &target, raw);
        let key = view["url_hash"].as_str().unwrap_or("").to_string();

        let record =
            |disposition: &str, verdict: Option<&Value>, store_url: bool| ObservationRecord {
                observation_id: view["observation_id"].as_str().unwrap_or("").to_string(),
                event_id: view["event_id"].as_str().map(str::to_string),
                observed_at: now_secs(),
                source: event.source.clone(),
                attribution: event.attribution.clone(),
                source_app: if event.source_app.is_empty() {
                    None
                } else {
                    Some(event.source_app.clone())
                },
                host: view["host"].as_str().map(str::to_string),
                url_redacted: if store_url {
                    view["url"].as_str().map(str::to_string)
                } else {
                    None
                },
                url_hash: Some(key.clone()),
                disposition: disposition.to_string(),
                verdict: verdict
                    .and_then(|v| v.get("verdict"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                risk_score: verdict
                    .and_then(|v| v.get("risk_score"))
                    .and_then(|v| v.as_i64()),
            };

        if self.is_duplicate(&key) {
            self.stats.deduplicated += 1;
            let _ =
                self.store
                    .record_observation(&record("deduplicated", None, self.store_full_urls));
            return Outcome {
                observation: view,
                verdict: None,
                disposition: "deduplicated".into(),
                error: None,
            };
        }

        let (verdict, disposition) = if let Some(cached) = self.store.get_verdict(&key) {
            self.stats.cache_hits += 1;
            (cached, "cache_hit".to_string())
        } else {
            let result = self.client.analyze(&payload);
            if result.ok {
                let v = result.verdict.expect("ok implies verdict");
                self.store.put_verdict(&key, &v, true, "endpoint");
                (
                    v,
                    if self.cfg.agent.dry_run {
                        "dry_run".to_string()
                    } else {
                        "submitted".to_string()
                    },
                )
            } else {
                // FR-EH-01: capture continues; the observation is queued durably.
                self.store
                    .enqueue(view["observation_id"].as_str().unwrap_or(""), &payload);
                self.stats.queued += 1;
                let _ =
                    self.store
                        .record_observation(&record("queued", None, self.store_full_urls));
                crate::log_debug!(
                    "agent",
                    "queued observation ({})",
                    result.error.unwrap_or_default()
                );
                return Outcome {
                    observation: view,
                    verdict: None,
                    disposition: "queued".into(),
                    error: Some("queued for retry".into()),
                };
            }
        };

        self.stats.analyzed += 1;
        let _ = self.store.record_observation(&record(
            &disposition,
            Some(&verdict),
            self.store_full_urls,
        ));

        // Enforcement (opt-in). The agent is the authority: it writes the
        // blocklist the browser reads via the native host. Browser-only — see
        // `crate::enforcement`.
        let mut blocked = false;
        if self.enforcement_enabled {
            if let Some(category) =
                crate::enforcement::category_for(&verdict, &self.block_categories)
            {
                let host = view["host"].as_str().unwrap_or("").to_string();
                if !host.is_empty() {
                    if self.blocklist.add(&host, &category) {
                        if let Err(e) = self.blocklist.save() {
                            crate::log_warn!("agent", "could not save blocklist: {e}");
                        } else {
                            crate::log_info!(
                                "enforcement",
                                "blocking {host} ({category}); list now {} domain(s)",
                                self.blocklist.len()
                            );
                        }
                    }
                    blocked = self.blocklist.contains(&host);
                }
            }
        }

        if (self.should_popup(&verdict) || (blocked && self.popup_on_block)) && self.popups_enabled
        {
            self.stats.popups += 1;
            if self.sync_popups {
                // `once` exits immediately after this call, so the popup must
                // render inline rather than on a detached thread.
                self.notifier.show(&verdict, &view);
            } else {
                // Popups run on their own thread so a blocking native dialog
                // can never stall capture (NFR-P-01).
                let notifier = self.notifier.clone();
                let v = verdict.clone();
                let o = view.clone();
                std::thread::spawn(move || {
                    notifier.show(&v, &o);
                });
            }
        }

        Outcome {
            observation: view,
            verdict: Some(verdict),
            disposition,
            error: None,
        }
    }

    // ------------------------------------------------------------------ //
    // Popup policy
    // ------------------------------------------------------------------ //
    /// Quiet mode + named threshold, never a raw number (FR-UI-09, FR-CF-03).
    pub fn should_popup(&self, verdict: &Value) -> bool {
        let name = verdict
            .get("verdict")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        if always_alert(name) {
            return true;
        }
        if self.threshold == "none" {
            return false;
        }
        let score = verdict
            .get("risk_score")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        match self.threshold.as_str() {
            "all" => true,
            "malicious" => score >= 70,
            _ => matches!(name, "suspicious" | "scam") || score >= 45,
        }
    }

    // ------------------------------------------------------------------ //
    // Queue drain + maintenance
    // ------------------------------------------------------------------ //
    pub fn drain_queue(&mut self, limit: i64) -> usize {
        let pending = self.store.dequeue(limit);
        let max_attempts = self.cfg.endpoint.max_attempts.max(1) as i64;
        let mut sent = 0;
        for (observation_id, payload, attempts) in pending {
            let result = self.client.analyze(&payload);
            if result.ok {
                let v = result.verdict.expect("ok implies verdict");
                let key = urlutil::url_hash(
                    payload.get("url").and_then(|v| v.as_str()).unwrap_or(""),
                    "",
                );
                self.store.put_verdict(&key, &v, true, "endpoint");
                self.store.drop_queued(&observation_id);
                sent += 1;
            } else if !result.retryable || attempts + 1 >= max_attempts {
                // FR-AN-05 / 5.4.6: a non-retryable error (400/401/403/413/422)
                // is discarded rather than retried forever.
                self.store.drop_queued(&observation_id);
            } else {
                let delay = (2.0f64).powi(attempts as i32).min(60.0);
                self.store
                    .mark_attempt(&observation_id, attempts + 1, delay);
            }
        }
        sent
    }

    pub fn maintain(&mut self) {
        self.store.trim_queue(self.max_entries);
        self.store.drop_stale(24.0 * 3600.0);
        self.store.purge_older_than(self.retention_days);
    }

    // ------------------------------------------------------------------ //
    // Main loop
    // ------------------------------------------------------------------ //
    pub fn tick(&mut self) -> usize {
        let mut processed = 0usize;
        // Collect events first to avoid holding a mutable borrow of `channels`
        // while `self` is borrowed mutably for analysis.
        let mut events: Vec<CaptureEvent> = Vec::new();
        for c in self.channels.iter_mut() {
            events.extend(c.poll());
        }
        for event in &events {
            crate::log_debug!(
                "agent",
                "event source={} meta={:?}",
                event.source,
                event.meta
            );
            processed += self.handle_event(event).len();
        }

        if !self.client.degraded() && self.store.queue_len() > 0 {
            processed += self.drain_queue(20);
        }

        self.maybe_reload_config();

        if self.last_maintenance.elapsed() > Duration::from_secs(3600) {
            self.last_maintenance = Instant::now();
            self.maintain();
        }
        processed
    }

    pub fn run(&mut self, duration: Option<f64>) {
        self.start();
        // Honour the channels' own cadence rather than a hard-coded tick.
        let tick = self
            .channels
            .iter()
            .map(|c| c.suggested_interval_ms())
            .min()
            .unwrap_or(250)
            .max(50);
        let deadline = duration.map(|d| Instant::now() + Duration::from_secs_f64(d));
        crate::log_info!(
            "agent",
            "watching for outbound links{}",
            duration
                .map(|d| format!(" for {d:.0}s"))
                .unwrap_or_default()
        );
        loop {
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    break;
                }
            }
            self.tick();
            std::thread::sleep(Duration::from_millis(tick));
        }
        self.stop();
    }

    pub fn status(&self) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_s": self.started.elapsed().as_secs_f64().round(),
            "device_id": self.device_id,
            "endpoint": self.client.base_url(),
            "dry_run": self.cfg.agent.dry_run,
            "degraded": self.client.degraded(),
            "channels": self.channel_names(),
            "stats": {
                "events": self.stats.events,
                "urls_extracted": self.stats.urls_extracted,
                "analyzed": self.stats.analyzed,
                "cache_hits": self.stats.cache_hits,
                "deduplicated": self.stats.deduplicated,
                "invalid": self.stats.invalid,
                "queued": self.stats.queued,
                "popups": self.stats.popups,
            },
            "store": self.store.counters(),
            "queue": self.store.queue_len(),
            "enforcement": {
                "enabled": self.enforcement_enabled,
                "action": self.block_action,
                "categories": self.block_categories,
                "blocklist_size": self.blocklist.len(),
            },
        })
    }

    /// Domains the browser has been told to block.
    pub fn blocklist_domains(&self) -> Vec<String> {
        self.blocklist.domains()
    }

    /// Watch this config file and hot-apply changes made by the settings page.
    pub fn set_config_path(&mut self, path: Option<std::path::PathBuf>) {
        self.config_mtime = path
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok())
            .and_then(|m| m.modified().ok());
        self.config_path = path;
    }

    /// Re-read config.toml when it changes and apply what can change safely.
    ///
    /// Not everything can be hot-applied: the endpoint URL and the channel
    /// exclude/allow lists are read at construction. Those need a restart, and
    /// the settings page says so.
    fn maybe_reload_config(&mut self) {
        let Some(path) = self.config_path.clone() else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&path) else {
            return;
        };
        let Ok(mtime) = meta.modified() else { return };
        if self.config_mtime == Some(mtime) {
            return;
        }
        self.config_mtime = Some(mtime);
        match Config::load(Some(&path)) {
            Ok(fresh) => {
                self.apply_config(fresh);
                crate::log_info!("agent", "settings reloaded from {}", path.display());
            }
            Err(e) => crate::log_warn!("agent", "could not reload settings: {e}"),
        }
    }

    fn apply_config(&mut self, fresh: Config) {
        self.threshold = fresh.presentation.threshold.clone();
        self.enforcement_enabled = fresh.enforcement.enabled;
        self.block_action = fresh.enforcement.action.clone();
        self.block_categories = fresh.enforcement.block_categories.clone();
        self.popup_on_block = fresh.enforcement.popup_on_block;
        self.store_full_urls = fresh.privacy.store_full_urls_locally;
        self.dedup_window = fresh.dedup.window_seconds;
        self.retention_days = fresh.storage.retention_days;
        self.max_entries = fresh.storage.max_entries;
        self.notifier = Notifier::new(&fresh);

        // Channels can be started and stopped live.
        for channel in self.channels.iter_mut() {
            let wanted = match channel.name() {
                "clipboard" => fresh.channels.clipboard.enabled,
                "network" => fresh.channels.network.enabled,
                "native" => fresh.channels.native.enabled,
                _ => true, // the spool is always on: it is the ingest path
            };
            if wanted {
                channel.start();
            } else {
                channel.stop();
            }
        }

        let mut changed = false;
        for domain in &fresh.enforcement.custom_blocklist {
            if self.blocklist.add(domain, "custom") {
                changed = true;
            }
        }
        if changed {
            if let Err(e) = self.blocklist.save() {
                crate::log_warn!("agent", "could not save blocklist: {e}");
            }
        }
        self.cfg = fresh;
    }

    /// Point the agent at a different blocklist.
    ///
    /// Exists so tests never write to the real user profile — which happened
    /// once during development and is not repeated here.
    pub fn set_blocklist(&mut self, blocklist: crate::enforcement::Blocklist) {
        self.blocklist = blocklist;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sign_payload;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    const SECRET: &str = "unit-test-secret";

    fn spawn_endpoint(
        verdict: &'static str,
        risk: i64,
        secret: &'static str,
        captured: Arc<Mutex<Vec<Value>>>,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut data = Vec::new();
                let mut buf = [0u8; 8192];
                let mut want: Option<usize> = None;
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if want.is_none() {
                                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                                    let head = String::from_utf8_lossy(&data[..pos]).to_lowercase();
                                    let cl = head
                                        .lines()
                                        .find_map(|l| l.strip_prefix("content-length:"))
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                        .unwrap_or(0);
                                    want = Some(pos + 4 + cl);
                                }
                            }
                            if let Some(w) = want {
                                if data.len() >= w {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body_start = data
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| p + 4)
                    .unwrap_or(data.len());
                if let Ok(obs) = serde_json::from_slice::<Value>(&data[body_start..]) {
                    captured.lock().unwrap().push(obs);
                }
                let mut v = json!({
                    "observation_id": "obs-1", "verdict_id": "v_1", "verdict": verdict,
                    "risk_score": risk, "confidence": 0.8, "categories": ["test"],
                    "explanation": "Stub verdict.", "recommended_action": "warn",
                    "evidence": [], "redirect_chain": [], "ttl_seconds": 3600,
                    "analyzed_at": "2026-01-01T00:00:00.000Z", "engines": {}
                });
                v["signature"] = json!(sign_payload(&v, secret));
                let body = v.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });
        format!("http://127.0.0.1:{port}/v1")
    }

    struct Fixture {
        agent: Agent,
        captured: Arc<Mutex<Vec<Value>>>,
    }

    impl Fixture {
        fn new(verdict: &'static str, risk: i64, secret: &'static str) -> Self {
            let captured = Arc::new(Mutex::new(Vec::new()));
            let base = spawn_endpoint(verdict, risk, secret, captured.clone());
            let mut cfg = Config::default();
            cfg.endpoint.base_url = base;
            cfg.endpoint.signing_secret = SECRET.into();
            cfg.endpoint.verify_signature = true;
            cfg.endpoint.max_attempts = 1;
            cfg.endpoint.rate_limit_per_minute = 10_000;
            cfg.presentation.popup_style = "none".into();
            cfg.channels.clipboard.enabled = false;
            let store = Store::open_in_memory(true).unwrap();
            // No channels: tests drive handle_event directly.
            let agent = Agent::new(cfg, store, Vec::new());
            Self { agent, captured }
        }
    }

    fn event(text: &str) -> CaptureEvent {
        CaptureEvent {
            text: text.into(),
            source: "clipboard".into(),
            source_app: "TestApp".into(),
            attribution: "medium".into(),
            ..Default::default()
        }
    }

    #[test]
    fn url_produces_a_verdict() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        let out = f.agent.handle_event(&event("https://example.com/a"));
        assert_eq!(out.len(), 1);
        assert!(out[0].verdict.is_some());
        assert_eq!(out[0].disposition, "submitted");
    }

    #[test]
    fn repeated_url_is_deduplicated() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        f.agent.handle_event(&event("https://example.com/a"));
        let out = f.agent.handle_event(&event("https://example.com/a"));
        assert_eq!(out[0].disposition, "deduplicated");
        assert_eq!(
            f.captured.lock().unwrap().len(),
            1,
            "second must not hit the wire"
        );
    }

    #[test]
    fn cache_serves_repeat_after_dedup_window() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        f.agent.handle_event(&event("https://example.com/a"));
        f.agent.dedup_window = 0.0;
        f.agent.seen.clear();
        let out = f.agent.handle_event(&event("https://example.com/a"));
        assert_eq!(out[0].disposition, "cache_hit");
        assert_eq!(
            f.captured.lock().unwrap().len(),
            1,
            "cache must avoid a request"
        );
    }

    #[test]
    fn secret_is_never_transmitted() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        f.agent.handle_event(&event(
            "https://example.com/reset?token=TOPSECRET123&utm_source=nl",
        ));
        let wire = f.captured.lock().unwrap()[0].to_string();
        assert!(!wire.contains("TOPSECRET123"), "secret leaked: {wire}");
        assert!(!wire.contains("utm_source=nl"));
        assert!(wire.contains("token"), "parameter name should be retained");
    }

    #[test]
    fn surrounding_text_is_never_transmitted() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        f.agent.handle_event(&event(
            "Hey Bob, the link is https://example.com/a — keep this quiet",
        ));
        let wire = f.captured.lock().unwrap()[0].to_string();
        assert!(!wire.contains("Hey Bob"));
        assert!(!wire.contains("keep this quiet"));
    }

    #[test]
    fn unsigned_verdict_is_rejected() {
        // Endpoint signs with a different key than the agent expects.
        let mut f = Fixture::new("suspicious", 70, "attacker-key");
        let out = f.agent.handle_event(&event("https://example.com/a"));
        assert!(
            out[0].verdict.is_none(),
            "unverified verdict must not surface"
        );
        assert_eq!(out[0].disposition, "queued");
    }

    #[test]
    fn no_url_produces_nothing() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        assert!(f.agent.handle_event(&event("just some prose")).is_empty());
        assert!(f.captured.lock().unwrap().is_empty());
    }

    #[test]
    fn payload_matches_the_contract() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        f.agent.handle_event(&event("https://example.com/a"));
        let obs = &f.captured.lock().unwrap()[0];
        for field in [
            "event_id",
            "observation_id",
            "url",
            "observed_at",
            "source",
            "attribution",
            "flags",
            "redaction",
            "client",
        ] {
            assert!(obs.get(field).is_some(), "missing contract field {field}");
        }
        assert_eq!(obs["client"]["contract_version"], "1.0");
    }

    #[test]
    fn quiet_mode_suppresses_benign_popups() {
        let mut cfg = Config::default();
        cfg.presentation.quiet_mode = true;
        let store = Store::open_in_memory(true).unwrap();
        let agent = Agent::new(cfg, store, Vec::new());
        assert!(!agent.should_popup(&json!({"verdict": "benign", "risk_score": 0})));
        assert!(!agent.should_popup(&json!({"verdict": "unknown", "risk_score": 25})));
        assert!(agent.should_popup(&json!({"verdict": "suspicious", "risk_score": 50})));
    }

    #[test]
    fn phishing_bypasses_quiet_mode() {
        let mut cfg = Config::default();
        cfg.presentation.quiet_mode = true;
        cfg.presentation.threshold = "none".into();
        let store = Store::open_in_memory(true).unwrap();
        let agent = Agent::new(cfg, store, Vec::new());
        assert!(agent.should_popup(&json!({"verdict": "phishing", "risk_score": 95})));
    }

    #[test]
    fn threshold_none_suppresses_everything_else() {
        let mut cfg = Config::default();
        cfg.presentation.threshold = "none".into();
        let store = Store::open_in_memory(true).unwrap();
        let agent = Agent::new(cfg, store, Vec::new());
        assert!(!agent.should_popup(&json!({"verdict": "suspicious", "risk_score": 60})));
    }

    #[test]
    fn audit_chain_survives_a_run() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        f.agent.handle_event(&event("https://example.com/a"));
        f.agent.handle_event(&event("https://example.com/b"));
        let (intact, checked) = f.agent.store.verify_chain();
        assert!(intact, "audit chain broken");
        assert_eq!(checked, 2);
    }

    #[test]
    fn iso8601_formatting_is_correct() {
        assert_eq!(iso8601_from_secs(0.0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            iso8601_from_secs(1_000_000_000.0),
            "2001-09-09T01:46:40.000Z"
        );
        assert_eq!(
            iso8601_from_secs(1_700_000_000.5),
            "2023-11-14T22:13:20.500Z"
        );
    }

    #[test]
    fn redirector_inner_target_is_analyzed() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        f.agent
            .handle_event(&event("https://bit.ly/x?url=https://evil-tld.top/login"));
        let obs = &f.captured.lock().unwrap()[0];
        assert!(obs["url"].as_str().unwrap().contains("evil-tld.top"));
        assert!(obs["context"]["outer_url"]
            .as_str()
            .unwrap_or("")
            .contains("bit.ly"));
    }

    #[test]
    fn mixed_script_flag_survives_canonicalization() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        // Cyrillic 'а' in the host
        f.agent
            .handle_event(&event("https://\u{0430}pple.com/verify"));
        let obs = &f.captured.lock().unwrap()[0];
        let flags = obs["flags"].as_array().unwrap();
        assert!(
            flags.iter().any(|f| f == "mixed_script_host"),
            "expected mixed_script_host, got {flags:?} (url={})",
            obs["url"]
        );
    }

    // ---- new capture channels (browser / network / native) ---- //

    fn channel_event(text: &str, source: &str, app: &str, host_only: bool) -> CaptureEvent {
        CaptureEvent {
            text: text.into(),
            source: source.into(),
            source_app: app.into(),
            attribution: "high".into(),
            host_only,
            ..Default::default()
        }
    }

    fn temp_blocklist(tag: &str) -> crate::enforcement::Blocklist {
        let mut p = std::env::temp_dir();
        p.push(format!("warden-agent-bl-{tag}-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        crate::enforcement::Blocklist::at(p)
    }

    #[test]
    fn enforcement_blocks_a_configured_category() {
        let mut f = Fixture::new("adult", 30, SECRET);
        f.agent.set_blocklist(temp_blocklist("adult"));
        f.agent.enforcement_enabled = true;
        f.agent.block_categories = vec!["adult".into()];
        f.agent
            .handle_event(&event("https://www.pornhub.com/watch"));
        let domains = f.agent.blocklist_domains();
        assert!(
            domains.iter().any(|d| d == "pornhub.com"),
            "expected pornhub.com in the blocklist, got {domains:?}"
        );
    }

    #[test]
    fn enforcement_is_inert_when_disabled() {
        let mut f = Fixture::new("adult", 30, SECRET);
        f.agent.set_blocklist(temp_blocklist("off"));
        f.agent.enforcement_enabled = false; // default
        f.agent.block_categories = vec!["adult".into()];
        f.agent
            .handle_event(&event("https://www.pornhub.com/watch"));
        assert!(
            f.agent.blocklist_domains().is_empty(),
            "enforcement must not act unless explicitly enabled (SRS C-06)"
        );
    }

    #[test]
    fn enforcement_ignores_unconfigured_categories() {
        let mut f = Fixture::new("adult", 30, SECRET);
        f.agent.set_blocklist(temp_blocklist("uncfg"));
        f.agent.enforcement_enabled = true;
        f.agent.block_categories = vec!["malware".into()]; // not adult
        f.agent
            .handle_event(&event("https://www.pornhub.com/watch"));
        assert!(f.agent.blocklist_domains().is_empty());
    }

    #[test]
    fn benign_traffic_is_never_blocked() {
        let mut f = Fixture::new("benign", 0, SECRET);
        f.agent.set_blocklist(temp_blocklist("benign"));
        f.agent.enforcement_enabled = true;
        f.agent.block_categories = vec!["adult".into(), "phishing".into()];
        f.agent
            .handle_event(&event("https://github.com/rust-lang/rust"));
        assert!(f.agent.blocklist_domains().is_empty());
    }

    #[test]
    fn browser_source_and_context_are_preserved() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        let out = f.agent.handle_event(&channel_event(
            "https://app.slack.com/client",
            "browser",
            "Chrome",
            false,
        ));
        assert_eq!(out.len(), 1);
        let obs = &f.captured.lock().unwrap()[0];
        assert_eq!(obs["source"], "browser");
        assert_eq!(obs["context"]["source_app"], "Chrome");
    }

    #[test]
    fn host_only_event_is_flagged_and_analyzed() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        let out = f
            .agent
            .handle_event(&channel_event("evil-tld.top", "network", "curl", true));
        assert_eq!(out.len(), 1, "host-only observation must still be analyzed");
        let obs = &f.captured.lock().unwrap()[0];
        assert!(obs["url"].as_str().unwrap().contains("evil-tld.top"));
        let flags = obs["flags"].as_array().unwrap();
        assert!(
            flags.iter().any(|f| f == "host_only"),
            "host-only must be flagged so the UI can say it is host-level: {flags:?}"
        );
    }

    #[test]
    fn host_only_accepts_an_ip_literal() {
        // A bare IP does not match the URL extractor, which is exactly why the
        // host-only path exists.
        let mut f = Fixture::new("suspicious", 70, SECRET);
        let out = f
            .agent
            .handle_event(&channel_event("203.0.113.5", "network", "curl", true));
        assert_eq!(out.len(), 1);
        let obs = &f.captured.lock().unwrap()[0];
        assert!(obs["url"].as_str().unwrap().contains("203.0.113.5"));
    }

    #[test]
    fn host_only_with_empty_host_is_dropped() {
        let mut f = Fixture::new("suspicious", 70, SECRET);
        assert!(f
            .agent
            .handle_event(&channel_event("   ", "network", "", true))
            .is_empty());
        assert!(f.captured.lock().unwrap().is_empty());
    }

    #[test]
    fn network_observation_commits_no_url_path() {
        // We must never imply we saw a path or query over the network.
        let mut f = Fixture::new("suspicious", 70, SECRET);
        f.agent
            .handle_event(&channel_event("example.com", "network", "curl", true));
        let url = f.captured.lock().unwrap()[0]["url"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            !url.contains("?") && !url.contains("#"),
            "unexpected query/fragment in {url}"
        );
    }
}
