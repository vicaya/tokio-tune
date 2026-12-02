//! Phase 5 / P5.3 unit & integration tests:
//! - `cargo tokio-tune lightsail-janitor` shared-account default (`tokio-tune=true` only,
//!   `createdAt + ttl < now`, ignoring creator-supplied `expires_at` tags)
//! - Opt-in dedicated-account age-only mode gated strictly on live `sts:GetCallerIdentity`
//!   match (aborting before deleting anything on account mismatch)
//! - Dry-run, partial `DeleteInstance` error resilience, validation & CLI disagreement guard
//! - Static security verification (`scripts/ci/check-lightsail-workflows.sh`) of
//!   `.github/workflows/tokio-tune-lightsail.yml` and `.github/workflows/tokio-tune-janitor.yml`
//!   (including negative mutation tests proving the checker rejects `pull_request` triggers,
//!   missing `environment: aws-lightsail`, and missing `if: always()` teardown).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cargo_tokio_tune::cli::run_with_args;
use cargo_tokio_tune::lightsail::{
    CreateInstanceRequest, JanitorOptions, JanitorSweepMode, LightsailApi, LightsailBundle,
    LightsailInstanceInfo, LightsailPortRule, MetricDatapoint, run_lightsail_janitor,
};
use cargo_tokio_tune::provider::ProviderError;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tt-p53-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct MockJanitorApi {
    caller_account: String,
    regions: Vec<String>,
    instances_by_region: BTreeMap<String, Vec<LightsailInstanceInfo>>,
    fail_delete_name: Option<String>,
    deleted: Mutex<Vec<(String, String)>>,
    list_calls: Mutex<usize>,
}

impl MockJanitorApi {
    fn sample(caller_account: &str, now: i64) -> Self {
        let mut us_instances = Vec::new();

        // 1. Owned (`tokio-tune=true`) + OLD (5h > 4h TTL) + FORGED FAR-FUTURE `expires_at`:
        //    MUST be deleted in BOTH modes (proves `expires_at` tag is ignored!).
        let mut forged_future = BTreeMap::new();
        forged_future.insert("tokio-tune".to_owned(), "true".to_owned());
        forged_future.insert("expires_at".to_owned(), (now + 86_400 * 365).to_string());
        us_instances.push(LightsailInstanceInfo {
            name: "tt-expired-forged-future".to_owned(),
            region: "us-east-1".to_owned(),
            availability_zone: Some("us-east-1a".to_owned()),
            bundle_id: "large_3_0".to_owned(),
            blueprint_id: "ubuntu_24_04".to_owned(),
            state: "running".to_owned(),
            public_ip: Some("198.51.100.1".to_owned()),
            private_ip: Some("10.0.0.1".to_owned()),
            ipv6_addresses: Vec::new(),
            created_at_unix_secs: Some(now - 5 * 3600),
            tags: forged_future,
        });

        // 2. Owned (`tokio-tune=true`) + FRESH (1h < 4h TTL) + PAST `expires_at`:
        //    MUST be skipped in BOTH modes (proves `createdAt + ttl < now` is authoritative!).
        let mut forged_past = BTreeMap::new();
        forged_past.insert("tokio-tune".to_owned(), "true".to_owned());
        forged_past.insert("expires_at".to_owned(), (now - 86_400).to_string());
        us_instances.push(LightsailInstanceInfo {
            name: "tt-fresh-past-expires-tag".to_owned(),
            region: "us-east-1".to_owned(),
            availability_zone: Some("us-east-1a".to_owned()),
            bundle_id: "large_3_0".to_owned(),
            blueprint_id: "ubuntu_24_04".to_owned(),
            state: "running".to_owned(),
            public_ip: Some("198.51.100.2".to_owned()),
            private_ip: Some("10.0.0.2".to_owned()),
            ipv6_addresses: Vec::new(),
            created_at_unix_secs: Some(now - 3600),
            tags: forged_past,
        });

        // 3. UNTAGGED unrelated instance + ANCIENT (20h > 4h TTL):
        //    MUST be skipped in shared mode; MUST be deleted in verified dedicated mode!
        us_instances.push(LightsailInstanceInfo {
            name: "prod-unrelated-db".to_owned(),
            region: "us-east-1".to_owned(),
            availability_zone: Some("us-east-1a".to_owned()),
            bundle_id: "large_3_0".to_owned(),
            blueprint_id: "ubuntu_24_04".to_owned(),
            state: "running".to_owned(),
            public_ip: Some("198.51.100.3".to_owned()),
            private_ip: Some("10.0.0.3".to_owned()),
            ipv6_addresses: Vec::new(),
            created_at_unix_secs: Some(now - 20 * 3600),
            tags: BTreeMap::new(),
        });

        // 4. Owned (`tokio-tune=true`) but MISSING `createdAt`:
        //    MUST be skipped (fail closed without authoritative `createdAt`).
        let mut missing_ts_tags = BTreeMap::new();
        missing_ts_tags.insert("tokio-tune".to_owned(), "true".to_owned());
        us_instances.push(LightsailInstanceInfo {
            name: "tt-missing-created-at".to_owned(),
            region: "us-east-1".to_owned(),
            availability_zone: None,
            bundle_id: "medium_3_0".to_owned(),
            blueprint_id: "ubuntu_24_04".to_owned(),
            state: "running".to_owned(),
            public_ip: None,
            private_ip: None,
            ipv6_addresses: Vec::new(),
            created_at_unix_secs: None,
            tags: missing_ts_tags,
        });

        let mut eu_instances = Vec::new();
        // 5. Owned + OLD in eu-west-1:
        let mut owned_eu = BTreeMap::new();
        owned_eu.insert("tokio-tune".to_owned(), "true".to_owned());
        eu_instances.push(LightsailInstanceInfo {
            name: "tt-eu-orphan".to_owned(),
            region: "eu-west-1".to_owned(),
            availability_zone: Some("eu-west-1a".to_owned()),
            bundle_id: "medium_3_0".to_owned(),
            blueprint_id: "ubuntu_24_04".to_owned(),
            state: "running".to_owned(),
            public_ip: Some("198.51.100.4".to_owned()),
            private_ip: Some("10.0.0.4".to_owned()),
            ipv6_addresses: Vec::new(),
            created_at_unix_secs: Some(now - 6 * 3600),
            tags: owned_eu,
        });

        let mut instances_by_region = BTreeMap::new();
        instances_by_region.insert("us-east-1".to_owned(), us_instances);
        instances_by_region.insert("eu-west-1".to_owned(), eu_instances);

        Self {
            caller_account: caller_account.to_owned(),
            regions: vec!["us-east-1".to_owned(), "eu-west-1".to_owned()],
            instances_by_region,
            fail_delete_name: None,
            deleted: Mutex::new(Vec::new()),
            list_calls: Mutex::new(0),
        }
    }
}

impl LightsailApi for MockJanitorApi {
    fn get_bundles(&self, _region: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
        Ok(Vec::new())
    }
    fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
        Ok(self.regions.clone())
    }
    fn create_instance(&self, _req: &CreateInstanceRequest) -> Result<(), ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "janitor is delete-only".to_owned(),
        })
    }
    fn get_instance(
        &self,
        _region: &str,
        _name: &str,
    ) -> Result<LightsailInstanceInfo, ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "unused".to_owned(),
        })
    }
    fn get_instances(&self, region: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
        *self.list_calls.lock().unwrap() += 1;
        Ok(self
            .instances_by_region
            .get(region)
            .cloned()
            .unwrap_or_default())
    }
    fn put_instance_public_ports(
        &self,
        _region: &str,
        _name: &str,
        _ports: &[LightsailPortRule],
    ) -> Result<(), ProviderError> {
        Err(ProviderError::Unsupported {
            reason: "janitor is delete-only".to_owned(),
        })
    }
    fn delete_instance(&self, region: &str, name: &str) -> Result<(), ProviderError> {
        if self.fail_delete_name.as_deref() == Some(name) {
            return Err(ProviderError::Telemetry {
                reason: format!("simulated DeleteInstance failure on `{name}`"),
            });
        }
        self.deleted
            .lock()
            .unwrap()
            .push((region.to_owned(), name.to_owned()));
        Ok(())
    }
    fn get_instance_metric_data(
        &self,
        _region: &str,
        _name: &str,
        _metric_name: &str,
        _period_secs: u32,
        _lookback_secs: u64,
    ) -> Result<Vec<MetricDatapoint>, ProviderError> {
        Ok(Vec::new())
    }
    fn get_caller_identity(&self) -> Result<String, ProviderError> {
        Ok(self.caller_account.clone())
    }
}

#[test]
fn janitor_shared_account_default_deletes_only_tagged_expired_ignoring_expires_at_tag() {
    let now = 1_800_000_000i64;
    let api = MockJanitorApi::sample("111122223333", now);
    let opts = JanitorOptions {
        ttl: Duration::from_secs(4 * 3600),
        dedicated_account_id: None,
        regions: Vec::new(),
        now_unix_secs: Some(now),
        dry_run: false,
    };

    let report = run_lightsail_janitor(&api, &opts).unwrap();
    assert_eq!(report.mode, JanitorSweepMode::SharedTagged);
    assert!(report.verified_account_id.is_none());
    assert_eq!(report.scanned_instances, 5);
    assert!(report.errors.is_empty());

    let del_names: Vec<&str> = report.deleted.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(del_names, vec!["tt-expired-forged-future", "tt-eu-orphan"]);

    let deleted_api = api.deleted.lock().unwrap();
    assert_eq!(deleted_api.len(), 2);
    // `prod-unrelated-db` MUST NOT be deleted in shared mode!
    assert!(!deleted_api.iter().any(|(_, n)| n == "prod-unrelated-db"));
    // `tt-fresh-past-expires-tag` MUST NOT be deleted (createdAt is only 1h ago)!
    assert!(
        !deleted_api
            .iter()
            .any(|(_, n)| n == "tt-fresh-past-expires-tag")
    );
    // `tt-missing-created-at` MUST NOT be deleted!
    assert!(
        !deleted_api
            .iter()
            .any(|(_, n)| n == "tt-missing-created-at")
    );

    let md = report.render_summary_md();
    assert!(md.contains("shared account (`tokio-tune=true` only)"));
    assert!(md.contains("tt-expired-forged-future"));
}

#[test]
fn janitor_dedicated_mode_aborts_on_sts_mismatch_and_sweeps_age_only_when_verified() {
    let now = 1_800_000_000i64;

    // Case A: Account ID mismatch -> MUST abort BEFORE listing or deleting any instance!
    let mismatch_api = MockJanitorApi::sample("999988887777", now);
    let opts_mismatch = JanitorOptions {
        ttl: Duration::from_secs(4 * 3600),
        dedicated_account_id: Some("123456789012".to_owned()),
        regions: Vec::new(),
        now_unix_secs: Some(now),
        dry_run: false,
    };
    let err = run_lightsail_janitor(&mismatch_api, &opts_mismatch).unwrap_err();
    assert!(
        matches!(err, ProviderError::InvalidInput { ref field, ref reason }
            if field == "lightsail.dedicated_account_id" && reason.contains("aborting janitor sweep")),
        "expected STS account mismatch abort, got {err:?}"
    );
    assert!(mismatch_api.deleted.lock().unwrap().is_empty());
    assert_eq!(*mismatch_api.list_calls.lock().unwrap(), 0);

    // Case B: Verified matching dedicated account -> deletes BOTH tagged AND untagged aged instances!
    let verified_api = MockJanitorApi::sample("123456789012", now);
    let opts_ok = JanitorOptions {
        ttl: Duration::from_secs(4 * 3600),
        dedicated_account_id: Some("123456789012".to_owned()),
        regions: Vec::new(),
        now_unix_secs: Some(now),
        dry_run: false,
    };
    let report = run_lightsail_janitor(&verified_api, &opts_ok).unwrap();
    assert_eq!(report.mode, JanitorSweepMode::DedicatedVerified);
    assert_eq!(report.verified_account_id.as_deref(), Some("123456789012"));
    let del_names: Vec<&str> = report.deleted.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        del_names,
        vec![
            "tt-expired-forged-future",
            "prod-unrelated-db",
            "tt-eu-orphan"
        ]
    );
    let md = report.render_summary_md();
    assert!(md.contains("verified dedicated account (age-only)"));
    assert!(md.contains("123456789012"));

    // Case C: Dry-run reports eligible instances without calling DeleteInstance!
    let dry_api = MockJanitorApi::sample("123456789012", now);
    let mut opts_dry = opts_ok.clone();
    opts_dry.dry_run = true;
    let dry_report = run_lightsail_janitor(&dry_api, &opts_dry).unwrap();
    assert_eq!(dry_report.deleted.len(), 3);
    assert!(dry_api.deleted.lock().unwrap().is_empty());
    assert!(dry_report.render_summary_md().contains("[DRY RUN]"));

    // Case D: Partial DeleteInstance failure records error & continues sweeping other instances!
    let mut partial_api = MockJanitorApi::sample("123456789012", now);
    partial_api.fail_delete_name = Some("tt-expired-forged-future".to_owned());
    let partial_report = run_lightsail_janitor(&partial_api, &opts_ok).unwrap();
    assert_eq!(partial_report.errors.len(), 1);
    assert_eq!(partial_report.deleted.len(), 2);
    assert!(partial_report.render_summary_md().contains("### Errors"));

    // Case E: Validation errors (`ttl < 1h`, malformed account ID, CLI vs config disagreement):
    assert!(
        run_lightsail_janitor(
            &verified_api,
            &JanitorOptions {
                ttl: Duration::from_secs(60),
                ..JanitorOptions::default()
            }
        )
        .is_err()
    );
    assert!(
        run_lightsail_janitor(
            &verified_api,
            &JanitorOptions {
                dedicated_account_id: Some("not-12-digits".to_owned()),
                ..JanitorOptions::default()
            }
        )
        .is_err()
    );

    // CLI fails closed if `--dedicated-account-id` disagrees with config `[lightsail].dedicated_account_id`:
    let dir = temp_dir("janitor-cli");
    let cfg_path = dir.join("tokio-tune.toml");
    fs::write(
        &cfg_path,
        r#"
[target]
run = "./bin/ref-server"
ready = { tcp = "127.0.0.1:8080" }
[[workload]]
name = "http"
driver = "http1"
target = "http://127.0.0.1:8080"
path = "/ping"
weight = 1.0
[[scenario]]
name = "lan"
netem = {}
[slo]
p99 = "50ms"
[lightsail]
enabled = true
dedicated_account_id = "123456789012"
"#,
    )
    .unwrap();
    let mut out = Vec::new();
    let mut err_buf = Vec::new();
    let cli_err = run_with_args(
        [
            "cargo-tokio-tune",
            "lightsail-janitor",
            "--config",
            cfg_path.to_str().unwrap(),
            "--dedicated-account-id",
            "999999999999",
        ],
        &mut out,
        &mut err_buf,
    );
    assert!(
        cli_err.is_err(),
        "CLI vs config dedicated_account_id disagreement must fail closed"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn static_security_check_passes_lightsail_and_janitor_workflows_and_rejects_unsafe_mutations() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = repo_root.join("scripts/ci/check-lightsail-workflows.sh");
    let ls_wf = repo_root.join(".github/workflows/tokio-tune-lightsail.yml");
    let jan_wf = repo_root.join(".github/workflows/tokio-tune-janitor.yml");

    // 1. Live repository workflows MUST pass every security & isolation check:
    let out = Command::new("sh")
        .arg(&script)
        .arg(&ls_wf)
        .arg(&jan_wf)
        .output()
        .expect("run check-lightsail-workflows.sh");
    assert!(
        out.status.success(),
        "check-lightsail-workflows.sh failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Negative mutation tests proving the checker rejects unsafe regressions:
    let dir = temp_dir("wf-mutations");
    let ls_raw = fs::read_to_string(&ls_wf).unwrap();
    let jan_raw = fs::read_to_string(&jan_wf).unwrap();

    // Mutation A: Adding `pull_request:` trigger to Lightsail workflow -> MUST FAIL!
    let bad_pr_ls = dir.join("bad-pr-lightsail.yml");
    fs::write(
        &bad_pr_ls,
        ls_raw.replacen("on:\n", "on:\n  pull_request:\n", 1),
    )
    .unwrap();
    let res_a = Command::new("sh")
        .arg(&script)
        .arg(&bad_pr_ls)
        .arg(&jan_wf)
        .output()
        .unwrap();
    assert!(
        !res_a.status.success(),
        "checker must reject pull_request trigger on Lightsail workflow"
    );

    // Mutation B: Removing protected `environment: aws-lightsail` -> MUST FAIL!
    let bad_env_ls = dir.join("bad-env-lightsail.yml");
    fs::write(
        &bad_env_ls,
        ls_raw.replace("environment: aws-lightsail", "# removed env"),
    )
    .unwrap();
    let res_b = Command::new("sh")
        .arg(&script)
        .arg(&bad_env_ls)
        .arg(&jan_wf)
        .output()
        .unwrap();
    assert!(
        !res_b.status.success(),
        "checker must reject missing `environment: aws-lightsail`"
    );

    // Mutation C: Replacing `delete-instance` with `stop-instance` -> MUST FAIL!
    let bad_stop_ls = dir.join("bad-stop-lightsail.yml");
    fs::write(
        &bad_stop_ls,
        ls_raw.replace("delete-instance", "stop-instance"),
    )
    .unwrap();
    let res_c = Command::new("sh")
        .arg(&script)
        .arg(&bad_stop_ls)
        .arg(&jan_wf)
        .output()
        .unwrap();
    assert!(
        !res_c.status.success(),
        "checker must reject stop-instance and missing DeleteInstance teardown"
    );

    // Mutation D: Adding `pull_request:` to janitor workflow -> MUST FAIL!
    let bad_pr_jan = dir.join("bad-pr-janitor.yml");
    fs::write(
        &bad_pr_jan,
        jan_raw.replacen("on:\n", "on:\n  pull_request:\n", 1),
    )
    .unwrap();
    let res_d = Command::new("sh")
        .arg(&script)
        .arg(&ls_wf)
        .arg(&bad_pr_jan)
        .output()
        .unwrap();
    assert!(
        !res_d.status.success(),
        "checker must reject pull_request trigger on janitor workflow"
    );

    let _ = fs::remove_dir_all(&dir);
}
