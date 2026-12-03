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
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cargo_tokio_tune::cli::run_with_args;
use cargo_tokio_tune::harness_config::HarnessConfig;
use cargo_tokio_tune::lightsail::{
    AwsCliLightsailClient, CreateInstanceRequest, EphemeralSshKeys, JanitorOptions,
    JanitorSweepMode, LightsailApi, LightsailBundle, LightsailInstanceInfo, LightsailPlanOptions,
    LightsailPortRule, LightsailRealpathOptions, MetricDatapoint, build_lightsail_plan,
    run_lightsail_janitor, run_lightsail_realpath_with_ssh_keys,
    run_lightsail_realpath_with_ssh_keys_and_clock,
};
use cargo_tokio_tune::provider::{CommandRunner, ExecOutput, ExecRequest, ProviderError};
use cargo_tokio_tune::realpath::RealpathRunArtifact;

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

    // Mutation E: Suppressing teardown failures with `|| true` -> MUST FAIL!
    let bad_teardown_ls = dir.join("bad-teardown-suppress.yml");
    fs::write(
        &bad_teardown_ls,
        ls_raw.replacen(
            "          if ! aws lightsail delete-instance \\",
            "          if ! aws lightsail delete-instance || true \\",
            1,
        ),
    )
    .unwrap();
    let res_e = Command::new("sh")
        .arg(&script)
        .arg(&bad_teardown_ls)
        .arg(&jan_wf)
        .output()
        .unwrap();
    assert!(
        !res_e.status.success(),
        "checker must reject `|| true` suppression in Lightsail teardown step"
    );

    // Mutation F: Ignoring missing realpath artifact on upload -> MUST FAIL!
    let bad_upload_ls = dir.join("bad-upload-ignore.yml");
    fs::write(
        &bad_upload_ls,
        ls_raw.replacen(
            "path: realpath-out/realpath-${{ matrix.entry.topology }}.json\n          if-no-files-found: error",
            "path: realpath-out/\n          if-no-files-found: ignore",
            1,
        ),
    )
    .unwrap();
    let res_f = Command::new("sh")
        .arg(&script)
        .arg(&bad_upload_ls)
        .arg(&jan_wf)
        .output()
        .unwrap();
    assert!(
        !res_f.status.success(),
        "checker must reject `if-no-files-found: ignore` on realpath artifact upload"
    );

    // Mutation G: Making committed profile optional before provisioning -> MUST FAIL!
    let bad_opt_prof = dir.join("bad-optional-profile.yml");
    fs::write(
        &bad_opt_prof,
        ls_raw.replacen(
            "if [ ! -f \"$PROFILE\" ]; then\n            echo \"missing candidate profile: $PROFILE (real-path A/B confirmation requires a committed profile)\" >&2\n            exit 1\n          fi",
            "if [ -f \"$PROFILE\" ]; then echo optional; fi",
            2,
        ),
    )
    .unwrap();
    let res_g = Command::new("sh")
        .arg(&script)
        .arg(&bad_opt_prof)
        .arg(&jan_wf)
        .output()
        .unwrap();
    assert!(
        !res_g.status.success(),
        "checker must reject optional-profile fallback in Lightsail workflow"
    );

    let _ = fs::remove_dir_all(&dir);
}

struct MockRealpathApi {
    created: Mutex<Vec<(String, String)>>,
    deleted: Mutex<Vec<(String, String)>>,
    instances: Mutex<BTreeMap<(String, String), LightsailInstanceInfo>>,
}

impl MockRealpathApi {
    fn new() -> Self {
        Self {
            created: Mutex::new(Vec::new()),
            deleted: Mutex::new(Vec::new()),
            instances: Mutex::new(BTreeMap::new()),
        }
    }

    fn bundles_for(_region: &str) -> Vec<LightsailBundle> {
        vec![
            LightsailBundle {
                bundle_id: "large_3_0".to_owned(),
                price_usd_monthly: 44.0,
                cpu_count: 2,
                ram_size_gb: 8.0,
                disk_size_gb: 160,
                transfer_per_month_gb: 5120,
                is_active: true,
                supported_platforms: vec!["LINUX_UNIX".to_owned()],
            },
            LightsailBundle {
                bundle_id: "medium_3_0".to_owned(),
                price_usd_monthly: 24.0,
                cpu_count: 2,
                ram_size_gb: 4.0,
                disk_size_gb: 80,
                transfer_per_month_gb: 4096,
                is_active: true,
                supported_platforms: vec!["LINUX_UNIX".to_owned()],
            },
        ]
    }
}

impl LightsailApi for MockRealpathApi {
    fn get_bundles(&self, region: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
        Ok(Self::bundles_for(region))
    }

    fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
        Ok(vec!["us-east-1".to_owned(), "eu-west-1".to_owned()])
    }

    fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
        let idx = self.created.lock().unwrap().len() as u8 + 10;
        self.created
            .lock()
            .unwrap()
            .push((req.region.clone(), req.instance_name.clone()));
        let tags: BTreeMap<String, String> = req
            .tags
            .iter()
            .map(|t| (t.key.clone(), t.value.clone()))
            .collect();
        let info = LightsailInstanceInfo {
            name: req.instance_name.clone(),
            region: req.region.clone(),
            availability_zone: Some(req.availability_zone.clone()),
            bundle_id: req.bundle_id.clone(),
            blueprint_id: req.blueprint_id.clone(),
            state: "running".to_owned(),
            public_ip: Some(format!("198.51.100.{idx}")),
            private_ip: Some(format!("10.0.0.{idx}")),
            ipv6_addresses: Vec::new(),
            created_at_unix_secs: Some(1_800_000_000),
            tags,
        };
        self.instances
            .lock()
            .unwrap()
            .insert((req.region.clone(), req.instance_name.clone()), info);
        Ok(())
    }

    fn get_instance(
        &self,
        region: &str,
        name: &str,
    ) -> Result<LightsailInstanceInfo, ProviderError> {
        self.instances
            .lock()
            .unwrap()
            .get(&(region.to_owned(), name.to_owned()))
            .cloned()
            .ok_or_else(|| ProviderError::Telemetry {
                reason: format!("missing mock instance {region}/{name}"),
            })
    }

    fn get_instances(&self, region: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
        Ok(self
            .instances
            .lock()
            .unwrap()
            .values()
            .filter(|i| i.region == region)
            .cloned()
            .collect())
    }

    fn put_instance_public_ports(
        &self,
        _region: &str,
        _name: &str,
        _ports: &[LightsailPortRule],
    ) -> Result<(), ProviderError> {
        Ok(())
    }

    fn delete_instance(&self, region: &str, name: &str) -> Result<(), ProviderError> {
        self.instances
            .lock()
            .unwrap()
            .remove(&(region.to_owned(), name.to_owned()));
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
        Ok(vec![
            MetricDatapoint {
                timestamp_unix_secs: 1_800_000_000,
                average: Some(98.0),
                minimum: Some(97.0),
                maximum: Some(99.0),
            },
            MetricDatapoint {
                timestamp_unix_secs: 1_800_000_060,
                average: Some(96.0),
                minimum: Some(95.0),
                maximum: Some(98.0),
            },
        ])
    }

    fn get_caller_identity(&self) -> Result<String, ProviderError> {
        Ok("111122223333".to_owned())
    }
}

struct MockRealpathRunner {
    fail_loadgen: AtomicBool,
    proc_stat_tick: AtomicU64,
    loadgen_cmds: Mutex<Vec<String>>,
}

impl MockRealpathRunner {
    fn new(fail_loadgen: bool) -> Self {
        Self {
            fail_loadgen: AtomicBool::new(fail_loadgen),
            proc_stat_tick: AtomicU64::new(0),
            loadgen_cmds: Mutex::new(Vec::new()),
        }
    }
}

impl CommandRunner for MockRealpathRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        if req.program == "scp" {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            });
        }
        let remote = req.args.last().map(String::as_str).unwrap_or("");
        if remote.contains("ARCH=$(uname -m)") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "ARCH=x86_64\nCPUS=2\nKERNEL=6.8.0-45-generic\nVENDOR=GenuineIntel\nMODEL=Xeon\nNUMA=1\nL3=32768K\n".to_owned(),
                stderr: String::new(),
            });
        }
        if remote.contains("ping -M do") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "1 packets transmitted, 1 received, 0% packet loss\nrtt min/avg/max/mdev = 67.5/68.0/68.5/0.3 ms\n".to_owned(),
                stderr: String::new(),
            });
        }
        if remote.contains("ping -c") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "64 bytes from 198.51.100.10: icmp_seq=1 ttl=52 time=68.0 ms\n\
                         64 bytes from 198.51.100.10: icmp_seq=2 ttl=52 time=68.2 ms\n\
                         64 bytes from 198.51.100.10: icmp_seq=3 ttl=52 time=68.4 ms\n\
                         3 packets transmitted, 3 received, 0% packet loss, time 401ms\n\
                         rtt min/avg/max/mdev = 68.0/68.2/68.4/0.2 ms\n"
                    .to_owned(),
                stderr: String::new(),
            });
        }
        if remote.contains("mtr --report") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: r#"{"report":{"hubs":[{"count":1},{"count":2},{"count":3}]}}"#.to_owned(),
                stderr: String::new(),
            });
        }
        if remote.contains("chronyc tracking") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "System time     : 0.000250000 seconds fast of NTP time\n".to_owned(),
                stderr: String::new(),
            });
        }
        if remote.contains("cat /proc/stat") {
            let n = self.proc_stat_tick.fetch_add(1, Ordering::Relaxed);
            let user = 10_000 + n * 500;
            let idle = 90_000 + n * 4500;
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: format!("cpu  {user} 0 1000 {idle} 0 0 0 10 0 0\n"),
                stderr: String::new(),
            });
        }
        if remote.contains("nohup ") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "4242\n".to_owned(),
                stderr: String::new(),
            });
        }
        if remote.contains("/proc/4242/stat") {
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: "120\n100\n".to_owned(),
                stderr: String::new(),
            });
        }
        if remote.contains("tokio-tune-loadgen") {
            self.loadgen_cmds.lock().unwrap().push(remote.to_owned());
            if self.fail_loadgen.load(Ordering::Relaxed) {
                return Ok(ExecOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: "simulated remote loadgen error".to_owned(),
                });
            }
            return Ok(ExecOutput {
                exit_code: 0,
                stdout: serde_json::json!({
                    "target_rate_rps": 100.0,
                    "configured_duration_ms": 1000,
                    "active_measure_duration_ms": 1000,
                    "warmup_requests": 10,
                    "stopped_by_byte_cap": false,
                    "aggregate": {
                        "scheduled": 100,
                        "ok": 100,
                        "goodput_rps": 100.0,
                        "error_rate": 0.0,
                        "latency": {
                            "p50_ns": 69_000_000,
                            "p90_ns": 71_000_000,
                            "p95_ns": 72_000_000,
                            "p99_ns": 74_000_000,
                            "p999_ns": 76_000_000,
                            "max_ns": 78_000_000
                        }
                    },
                    "telemetry": {
                        "cpu_available": true,
                        "cpu_saturation_ratio": 0.25,
                        "saturated": false,
                        "saturation_reasons": []
                    }
                })
                .to_string(),
                stderr: String::new(),
            });
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

#[test]
fn lightsail_realpath_runner_enforces_limits_writes_artifact_and_tears_down_on_error() {
    let dir = temp_dir("realpath-runner");
    let cfg_path = dir.join("tokio-tune.toml");
    let bin_tar = dir.join("bin.tar");
    fs::write(&bin_tar, b"dummy-tar-payload").unwrap();

    fs::write(
        &cfg_path,
        r#"
[target]
run = "./bin/ref-server --http 10.200.2.2:8080"
ready = { http = "http://10.200.2.2:8080/healthz" }
[[workload]]
name = "http"
driver = "http1"
target = "10.200.2.2:8080"
path = "/echo"
weight = 1.0
[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.02%" }
[slo]
p99 = "200ms"
[lightsail]
enabled = true
role_arn = "arn:aws:iam::111122223333:role/tokio-tune-lightsail-runner"
budget_usd = 10.0
max_egress_gb = 25.0
ttl = "4h"
[[lightsail.topology]]
name = "use1-hub"
server = { region = "us-east-1", bundle = "large_3_0" }
clients = [{ region = "eu-west-1", bundle = "medium_3_0", scenario = "cross_region" }]
"#,
    )
    .unwrap();
    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let ls_cfg = harness.lightsail.as_ref().unwrap();

    let plan_api = MockRealpathApi::new();
    let plan = build_lightsail_plan(
        &plan_api,
        ls_cfg,
        &LightsailPlanOptions {
            run_id: "ls-42".to_owned(),
            run_duration: Duration::from_secs(3600),
            ..LightsailPlanOptions::default()
        },
    )
    .unwrap();
    assert!(plan.within_budget);
    let alloc = plan.allocation_for("use1-hub").unwrap();

    let dummy_keys = || {
        EphemeralSshKeys::from_pem_material(
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-client\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestClientKey test",
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-host\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey test",
        )
        .unwrap()
    };

    let profile_path = dir.join("profile.toml");
    fs::write(&profile_path, "schema_version = 2\n").unwrap();

    // 1. Exceeding the approved matrix entry budget ceiling MUST abort before CreateInstance.
    let mut over_opts = LightsailRealpathOptions::new(
        "ls-42",
        "use1-hub",
        alloc.allocated_budget_usd + 1.0,
        alloc.max_egress_gb,
        "203.0.113.10".parse::<IpAddr>().unwrap(),
        bin_tar.clone(),
    );
    over_opts.profile_path = Some(profile_path.clone());
    over_opts.blocks = 1;
    over_opts.ready_poll_interval = Duration::ZERO;
    let over_api = MockRealpathApi::new();
    let over_err = run_lightsail_realpath_with_ssh_keys(
        over_api,
        MockRealpathRunner::new(false),
        &harness,
        &plan,
        &over_opts,
        dummy_keys(),
    )
    .unwrap_err();
    assert!(
        matches!(over_err, ProviderError::InvalidInput { ref field, .. } if field == "lightsail.allocated_budget_usd"),
        "expected budget cap rejection, got {over_err:?}"
    );

    // 1b. Missing committed candidate profile MUST fail closed BEFORE provisioning
    //     so a baseline-vs-baseline run can never produce an A/B confirmation.
    struct RefApi<'a>(&'a MockRealpathApi);
    impl LightsailApi for RefApi<'_> {
        fn get_bundles(&self, r: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
            self.0.get_bundles(r)
        }
        fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
            self.0.get_regions()
        }
        fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
            self.0.create_instance(req)
        }
        fn get_instance(&self, r: &str, n: &str) -> Result<LightsailInstanceInfo, ProviderError> {
            self.0.get_instance(r, n)
        }
        fn get_instances(&self, r: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
            self.0.get_instances(r)
        }
        fn put_instance_public_ports(
            &self,
            r: &str,
            n: &str,
            p: &[LightsailPortRule],
        ) -> Result<(), ProviderError> {
            self.0.put_instance_public_ports(r, n, p)
        }
        fn delete_instance(&self, r: &str, n: &str) -> Result<(), ProviderError> {
            self.0.delete_instance(r, n)
        }
        fn get_instance_metric_data(
            &self,
            r: &str,
            n: &str,
            m: &str,
            p: u32,
            l: u64,
        ) -> Result<Vec<MetricDatapoint>, ProviderError> {
            self.0.get_instance_metric_data(r, n, m, p, l)
        }
        fn get_caller_identity(&self) -> Result<String, ProviderError> {
            self.0.get_caller_identity()
        }
    }

    let missing_prof_opts = LightsailRealpathOptions::new(
        "ls-42",
        "use1-hub",
        alloc.allocated_budget_usd,
        alloc.max_egress_gb,
        "203.0.113.10".parse::<IpAddr>().unwrap(),
        bin_tar.clone(),
    );
    let no_prof_api = MockRealpathApi::new();
    let no_prof_err = run_lightsail_realpath_with_ssh_keys(
        RefApi(&no_prof_api),
        MockRealpathRunner::new(false),
        &harness,
        &plan,
        &missing_prof_opts,
        dummy_keys(),
    )
    .unwrap_err();
    assert!(
        matches!(no_prof_err, ProviderError::InvalidInput { ref field, .. } if field == "lightsail.profile"),
        "missing profile_path must fail closed before provisioning, got {no_prof_err:?}"
    );
    assert!(
        no_prof_api.created.lock().unwrap().is_empty(),
        "missing profile must NEVER provision Lightsail instances"
    );

    // Non-existent profile path also fails before provisioning.
    let mut nonexistent_prof_opts = missing_prof_opts;
    nonexistent_prof_opts.profile_path = Some(dir.join("does-not-exist-profile.toml"));
    let nonexistent_err = run_lightsail_realpath_with_ssh_keys(
        RefApi(&no_prof_api),
        MockRealpathRunner::new(false),
        &harness,
        &plan,
        &nonexistent_prof_opts,
        dummy_keys(),
    )
    .unwrap_err();
    assert!(
        matches!(nonexistent_err, ProviderError::InvalidInput { ref field, .. } if field == "lightsail.profile"),
        "non-existent profile must fail closed before provisioning, got {nonexistent_err:?}"
    );
    assert!(no_prof_api.created.lock().unwrap().is_empty());

    // CLI `lightsail-realpath` also rejects omitting `--profile`.
    let plan_file = dir.join("lightsail-plan.json");
    plan.write_to_file(&plan_file).unwrap();
    let mut cli_out = Vec::new();
    let mut cli_err = Vec::new();
    let cli_missing_prof = run_with_args(
        [
            "cargo-tokio-tune",
            "lightsail-realpath",
            "--config",
            cfg_path.to_str().unwrap(),
            "--plan",
            plan_file.to_str().unwrap(),
            "--topology",
            "use1-hub",
            "--run-id",
            "ls-42",
            "--allocated-budget-usd",
            &format!("{:.2}", alloc.allocated_budget_usd),
            "--max-egress-gb",
            &format!("{:.2}", alloc.max_egress_gb),
            "--runner-ip",
            "203.0.113.10",
            "--bin-tar",
            bin_tar.to_str().unwrap(),
            "--out",
            dir.join("never-written.json").to_str().unwrap(),
        ],
        &mut cli_out,
        &mut cli_err,
    );
    assert!(
        cli_missing_prof.is_err(),
        "CLI lightsail-realpath must require --profile"
    );

    // 2. Happy path provisions instances, enforces --max-bytes, produces valid RealpathRunArtifact,
    //    and deletes every created instance on completion.
    let mut ok_opts = LightsailRealpathOptions::new(
        "ls-42",
        "use1-hub",
        alloc.allocated_budget_usd,
        alloc.max_egress_gb,
        "203.0.113.10".parse::<IpAddr>().unwrap(),
        bin_tar.clone(),
    );
    ok_opts.profile_path = Some(profile_path);
    ok_opts.blocks = 1;
    ok_opts.run_duration_budget = Duration::from_secs(3600);
    ok_opts.trial_duration = Duration::from_secs(1);
    ok_opts.trial_warmup = Duration::from_secs(0);
    ok_opts.ready_poll_interval = Duration::ZERO;

    let ok_api = MockRealpathApi::new();
    let ok_runner = MockRealpathRunner::new(false);
    let artifact = run_lightsail_realpath_with_ssh_keys(
        ok_api,
        ok_runner,
        &harness,
        &plan,
        &ok_opts,
        dummy_keys(),
    )
    .unwrap();
    assert_eq!(artifact.run_id, "ls-42");
    assert_eq!(artifact.topology, "use1-hub");
    assert_eq!(artifact.server_region, "us-east-1");
    assert_eq!(artifact.probes.len(), 1);
    assert_eq!(artifact.probes[0].to_region, "eu-west-1");
    assert_eq!(artifact.probes[0].pmtu_bytes, Some(1500));
    assert_eq!(artifact.blocks.len(), 1);
    assert_eq!(artifact.blocks[0].baseline_trials.len(), 3);
    assert_eq!(artifact.blocks[0].candidate_trials.len(), 3);

    let out_file = dir.join("realpath-use1-hub.json");
    artifact.write_to_file(&out_file).unwrap();
    let roundtrip = RealpathRunArtifact::from_file(&out_file).unwrap();
    assert_eq!(roundtrip, artifact);

    // 3. Error path (remote loadgen fails) MUST still delete every created Lightsail instance.
    struct TrackingApi<'a>(&'a MockRealpathApi);
    impl LightsailApi for TrackingApi<'_> {
        fn get_bundles(&self, r: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
            self.0.get_bundles(r)
        }
        fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
            self.0.get_regions()
        }
        fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
            self.0.create_instance(req)
        }
        fn get_instance(&self, r: &str, n: &str) -> Result<LightsailInstanceInfo, ProviderError> {
            self.0.get_instance(r, n)
        }
        fn get_instances(&self, r: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
            self.0.get_instances(r)
        }
        fn put_instance_public_ports(
            &self,
            r: &str,
            n: &str,
            p: &[LightsailPortRule],
        ) -> Result<(), ProviderError> {
            self.0.put_instance_public_ports(r, n, p)
        }
        fn delete_instance(&self, r: &str, n: &str) -> Result<(), ProviderError> {
            self.0.delete_instance(r, n)
        }
        fn get_instance_metric_data(
            &self,
            r: &str,
            n: &str,
            m: &str,
            p: u32,
            l: u64,
        ) -> Result<Vec<MetricDatapoint>, ProviderError> {
            self.0.get_instance_metric_data(r, n, m, p, l)
        }
        fn get_caller_identity(&self) -> Result<String, ProviderError> {
            self.0.get_caller_identity()
        }
    }
    struct TrackingRunner<'a>(&'a MockRealpathRunner);
    impl CommandRunner for TrackingRunner<'_> {
        fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            self.0.run(req)
        }
    }

    let fail_api = MockRealpathApi::new();
    let fail_runner = MockRealpathRunner::new(true);
    let err = run_lightsail_realpath_with_ssh_keys(
        TrackingApi(&fail_api),
        TrackingRunner(&fail_runner),
        &harness,
        &plan,
        &ok_opts,
        dummy_keys(),
    )
    .unwrap_err();
    assert!(
        matches!(err, ProviderError::CommandFailed { .. }),
        "expected remote loadgen failure, got {err:?}"
    );
    let created = fail_api.created.lock().unwrap();
    let deleted = fail_api.deleted.lock().unwrap();
    assert_eq!(created.len(), 2, "server + client should have been created");
    for inst in created.iter() {
        assert!(
            deleted.contains(inst),
            "error path MUST tear down created instance {inst:?}; deleted={deleted:?}"
        );
    }
    let lg_cmds = fail_runner.loadgen_cmds.lock().unwrap();
    assert!(
        lg_cmds.iter().any(|c| c.contains("--max-bytes")),
        "remote loadgen invocation must enforce --max-bytes cap: {lg_cmds:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lightsail_workflow_teardown_step_continues_across_failures_and_fails_with_retry_targets() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wf_path = repo_root.join(".github/workflows/tokio-tune-lightsail.yml");

    // Extract the exact `run:` script from the `Always delete Lightsail instances...` step.
    let extract = Command::new("python3")
        .arg("-c")
        .arg(
            r#"
import json, subprocess, sys
wf = sys.argv[1]
try:
    import yaml
    with open(wf, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
except ImportError:
    raw = subprocess.check_output(
        ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), aliases: true))", wf],
        text=True,
    )
    doc = json.loads(raw)
for step in doc["jobs"]["realpath"]["steps"]:
    if isinstance(step, dict) and step.get("name") == "Always delete Lightsail instances for this run and topology":
        sys.stdout.write(step["run"])
        sys.exit(0)
sys.exit(1)
"#,
        )
        .arg(&wf_path)
        .output()
        .expect("extract teardown step from tokio-tune-lightsail.yml");
    assert!(
        extract.status.success(),
        "failed to extract teardown script: {}",
        String::from_utf8_lossy(&extract.stderr)
    );
    let teardown_script = String::from_utf8(extract.stdout).unwrap();

    let dir = temp_dir("wf-teardown");
    let fake_bin = dir.join("bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let log_file = dir.join("deleted.log");

    // Stub `aws` CLI controlled via `STUB_MODE` env var.
    let stub_aws = fake_bin.join("aws");
    fs::write(
        &stub_aws,
        r#"#!/usr/bin/env sh
set -eu
shift # lightsail
sub="$1"
shift
reg=""
inst=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --region) reg="$2"; shift 2 ;;
    --instance-name) inst="$2"; shift 2 ;;
    *) shift ;;
  esac
done
case "$STUB_MODE:$sub:$reg:$inst" in
  partial:get-regions::)
    printf 'us-east-1\teu-west-1\tap-northeast-1\n'
    exit 0
    ;;
  partial:get-instances:eu-west-1:)
    echo "ThrottlingException: Rate exceeded" >&2
    exit 1
    ;;
  partial:get-instances:us-east-1:)
    printf 'tt-bad\ttt-good\n'
    exit 0
    ;;
  partial:get-instances:ap-northeast-1:)
    printf 'tt-ap\n'
    exit 0
    ;;
  partial:delete-instance:us-east-1:tt-bad)
    echo "OperationFailureException: busy" >&2
    exit 1
    ;;
  partial:delete-instance:*:*)
    printf '%s/%s\n' "$reg" "$inst" >> "$DELETE_LOG"
    exit 0
    ;;
  regions_fail:get-regions::)
    echo "ThrottlingException: get-regions throttled" >&2
    exit 1
    ;;
  regions_fail:get-instances:us-east-1:)
    printf 'tt-fallback-srv\n'
    exit 0
    ;;
  regions_fail:get-instances:eu-west-1:)
    printf 'tt-fallback-cli\n'
    exit 0
    ;;
  regions_fail:delete-instance:*:*)
    printf '%s/%s\n' "$reg" "$inst" >> "$DELETE_LOG"
    exit 0
    ;;
  clean:get-regions::)
    printf 'us-east-1\n'
    exit 0
    ;;
  clean:get-instances:us-east-1:)
    printf 'tt-clean\n'
    exit 0
    ;;
  clean:delete-instance:us-east-1:tt-clean)
    printf '%s/%s\n' "$reg" "$inst" >> "$DELETE_LOG"
    exit 0
    ;;
  *)
    echo "unexpected stub aws call: $STUB_MODE:$sub:$reg:$inst" >&2
    exit 2
    ;;
esac
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub_aws, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", fake_bin.display());

    // Case 1: Throttled eu-west-1 get-instances AND failed us-east-1/tt-bad delete-instance.
    // Must STILL delete us-east-1/tt-good and ap-northeast-1/tt-ap, then exit non-zero naming both failures!
    let _ = fs::remove_file(&log_file);
    let res1 = Command::new("sh")
        .arg("-c")
        .arg(&teardown_script)
        .current_dir(&dir)
        .env("PATH", &test_path)
        .env("STUB_MODE", "partial")
        .env("DELETE_LOG", &log_file)
        .env("RUN_ID", "ls-99")
        .env("TOPOLOGY", "use1-hub")
        .output()
        .unwrap();
    assert!(
        !res1.status.success(),
        "teardown step must fail when any region listing or deletion fails"
    );
    let stderr1 = String::from_utf8_lossy(&res1.stderr);
    assert!(
        stderr1.contains("region:eu-west-1"),
        "stderr must name throttled region for retry, got:\n{stderr1}"
    );
    assert!(
        stderr1.contains("instance:us-east-1/tt-bad"),
        "stderr must name failed instance for retry, got:\n{stderr1}"
    );
    let deleted1 = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        deleted1.contains("us-east-1/tt-good") && deleted1.contains("ap-northeast-1/tt-ap"),
        "teardown must continue deleting healthy instances across remaining regions; deleted:\n{deleted1}"
    );

    // Case 2: Throttled `get-regions` falls back to topology regions from `lightsail-plan.json`
    // to sweep known regions, while still exiting non-zero so retry/janitor attention is signaled.
    let _ = fs::remove_file(&log_file);
    fs::write(
        dir.join("lightsail-plan.json"),
        serde_json::json!({
            "topologies": [{
                "topology_name": "use1-hub",
                "server_region": "us-east-1",
                "nodes": [
                    {"region": "us-east-1"},
                    {"region": "eu-west-1"}
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let res2 = Command::new("sh")
        .arg("-c")
        .arg(&teardown_script)
        .current_dir(&dir)
        .env("PATH", &test_path)
        .env("STUB_MODE", "regions_fail")
        .env("DELETE_LOG", &log_file)
        .env("RUN_ID", "ls-99")
        .env("TOPOLOGY", "use1-hub")
        .output()
        .unwrap();
    assert!(
        !res2.status.success(),
        "teardown step must fail when get-regions fails"
    );
    let stderr2 = String::from_utf8_lossy(&res2.stderr);
    assert!(
        stderr2.contains("region-discovery:get-regions"),
        "stderr must report get-regions failure, got:\n{stderr2}"
    );
    let deleted2 = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        deleted2.contains("us-east-1/tt-fallback-srv")
            && deleted2.contains("eu-west-1/tt-fallback-cli"),
        "teardown must sweep fallback plan regions even when get-regions fails; deleted:\n{deleted2}"
    );

    // Case 3: Clean sweep exits 0.
    let _ = fs::remove_file(&log_file);
    let res3 = Command::new("sh")
        .arg("-c")
        .arg(&teardown_script)
        .current_dir(&dir)
        .env("PATH", &test_path)
        .env("STUB_MODE", "clean")
        .env("DELETE_LOG", &log_file)
        .env("RUN_ID", "ls-99")
        .env("TOPOLOGY", "use1-hub")
        .output()
        .unwrap();
    assert!(
        res3.status.success(),
        "clean teardown must succeed; stderr:\n{}",
        String::from_utf8_lossy(&res3.stderr)
    );
    let deleted3 = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(deleted3.contains("us-east-1/tt-clean"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn lightsail_realpath_mixed_workloads_share_measurement_window_with_timestamped_mocks() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("mixed-window");
    let work_dir = dir.join("remote-work");
    fs::create_dir_all(work_dir.join("bin")).unwrap();
    let cfg_path = dir.join("tokio-tune.toml");
    let profile_path = dir.join("profile.toml");
    let bin_tar = dir.join("bin.tar");
    let ts_log = dir.join("workload-timestamps.log");
    fs::write(&bin_tar, b"dummy-tar").unwrap();
    fs::write(&profile_path, "schema_version = 2\n").unwrap();

    // 50/50 mixed-workload harness at 500 req/s offered knee rate.
    fs::write(
        &cfg_path,
        r#"
[target]
run = "./bin/ref-server --http 10.200.2.2:8080"
ready = { http = "http://10.200.2.2:8080/healthz" }
[[workload]]
name = "http_alpha"
driver = "http1"
target = "10.200.2.2:8080"
path = "/alpha"
weight = 0.5
[[workload]]
name = "http_beta"
driver = "http1"
target = "10.200.2.2:8080"
path = "/beta"
weight = 0.5
[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.02%" }
[slo]
p99 = "200ms"
[lightsail]
enabled = true
role_arn = "arn:aws:iam::111122223333:role/tokio-tune-lightsail-runner"
budget_usd = 10.0
max_egress_gb = 25.0
ttl = "4h"
[[lightsail.topology]]
name = "use1-hub"
server = { region = "us-east-1", bundle = "large_3_0" }
clients = [{ region = "eu-west-1", bundle = "medium_3_0", scenario = "cross_region" }]
"#,
    )
    .unwrap();

    // Executable mock `tokio-tune-loadgen` that records exact monotonic start/end
    // timestamps around a 150ms window and emits a valid LoadgenSummaryReport JSON
    // whose goodput matches its requested `--rate`.
    let mock_lg = work_dir.join("bin/tokio-tune-loadgen");
    fs::write(
        &mock_lg,
        format!(
            r#"#!/usr/bin/env python3
import json, os, sys, time

args = sys.argv[1:]
path = ""
rate = 0.0
i = 0
while i < len(args):
    if args[i] == "--path" and i + 1 < len(args):
        path = args[i + 1]
        i += 2
    elif args[i] == "--rate" and i + 1 < len(args):
        rate = float(args[i + 1])
        i += 2
    else:
        i += 1

start_ns = time.monotonic_ns()
time.sleep(0.15)
end_ns = time.monotonic_ns()

with open({ts_log:?}, "a", encoding="utf-8") as fh:
    fh.write(f"{{path}} {{rate:.3f}} {{start_ns}} {{end_ns}}\n")

if os.environ.get("FAIL_PATH") == path:
    sys.stderr.write(f"simulated failure on {{path}}\n")
    sys.exit(1)

ok = max(1, int(round(rate)))
print(json.dumps({{
    "target_rate_rps": rate,
    "configured_duration_ms": 1000,
    "active_measure_duration_ms": 1000,
    "warmup_requests": 10,
    "stopped_by_byte_cap": False,
    "aggregate": {{
        "scheduled": ok,
        "ok": ok,
        "goodput_rps": rate,
        "error_rate": 0.0,
        "latency": {{
            "p50_ns": 69000000,
            "p90_ns": 71000000,
            "p95_ns": 72000000,
            "p99_ns": 74000000,
            "p999_ns": 76000000,
            "max_ns": 78000000
        }}
    }},
    "telemetry": {{
        "cpu_available": True,
        "cpu_saturation_ratio": 0.25,
        "saturated": False,
        "saturation_reasons": []
    }}
}}))
"#
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_lg, fs::Permissions::from_mode(0o755)).unwrap();

    struct LocalMixedRunner {
        inner: MockRealpathRunner,
        fail_path: Option<String>,
    }
    impl CommandRunner for LocalMixedRunner {
        fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            let remote = req.args.last().map(String::as_str).unwrap_or("");
            if req.program == "ssh"
                && remote.contains("tokio-tune-loadgen")
                && remote.contains("mktemp -d")
            {
                let mut cmd = Command::new("sh");
                cmd.arg("-c").arg(remote);
                if let Some(ref fp) = self.fail_path {
                    cmd.env("FAIL_PATH", fp);
                }
                let out = cmd.output().map_err(|e| ProviderError::CommandIo {
                    program: "sh".to_owned(),
                    source: e,
                })?;
                return Ok(ExecOutput {
                    exit_code: out.status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                });
            }
            self.inner.run(req)
        }
    }

    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let ls_cfg = harness.lightsail.as_ref().unwrap();
    let plan = build_lightsail_plan(
        &MockRealpathApi::new(),
        ls_cfg,
        &LightsailPlanOptions {
            run_id: "ls-mix".to_owned(),
            run_duration: Duration::from_secs(3600),
            ..LightsailPlanOptions::default()
        },
    )
    .unwrap();
    let alloc = plan.allocation_for("use1-hub").unwrap();
    let dummy_keys = || {
        EphemeralSshKeys::from_pem_material(
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-client\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestClientKey test",
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-host\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey test",
        )
        .unwrap()
    };

    let mut opts = LightsailRealpathOptions::new(
        "ls-mix",
        "use1-hub",
        alloc.allocated_budget_usd,
        alloc.max_egress_gb,
        "203.0.113.10".parse::<IpAddr>().unwrap(),
        bin_tar,
    );
    opts.profile_path = Some(profile_path);
    opts.remote_work_dir = work_dir.display().to_string();
    opts.blocks = 1;
    opts.offered_rps = 500.0;
    opts.trial_duration = Duration::from_secs(1);
    opts.trial_warmup = Duration::from_secs(0);
    opts.ready_poll_interval = Duration::ZERO;

    let artifact = run_lightsail_realpath_with_ssh_keys(
        MockRealpathApi::new(),
        LocalMixedRunner {
            inner: MockRealpathRunner::new(false),
            fail_path: None,
        },
        &harness,
        &plan,
        &opts,
        dummy_keys(),
    )
    .unwrap();

    // Parse all recorded `(path, rate, start_ns, end_ns)` intervals from the 6 regime runs
    // (1 block × 2 halves × 3 regimes = 6 runs × 2 workloads = 12 entries).
    let raw_log = fs::read_to_string(&ts_log).unwrap();
    let entries: Vec<(String, f64, u128, u128)> = raw_log
        .lines()
        .map(|l| {
            let p: Vec<&str> = l.split_whitespace().collect();
            (
                p[0].to_owned(),
                p[1].parse::<f64>().unwrap(),
                p[2].parse::<u128>().unwrap(),
                p[3].parse::<u128>().unwrap(),
            )
        })
        .collect();
    assert_eq!(entries.len(), 12, "expected 6 regime pairs × 2 workloads");

    let mut alphas: Vec<(f64, u128, u128)> = entries
        .iter()
        .filter(|(p, _, _, _)| p == "/alpha")
        .map(|(_, r, s, e)| (*r, *s, *e))
        .collect();
    let mut betas: Vec<(f64, u128, u128)> = entries
        .iter()
        .filter(|(p, _, _, _)| p == "/beta")
        .map(|(_, r, s, e)| (*r, *s, *e))
        .collect();
    alphas.sort_by_key(|x| x.1);
    betas.sort_by_key(|x| x.1);
    assert_eq!(alphas.len(), 6);
    assert_eq!(betas.len(), 6);

    for (idx, ((ra, sa, ea), (rb, sb, eb))) in alphas.iter().zip(betas.iter()).enumerate() {
        assert!(
            (*ra - *rb).abs() < 1e-3,
            "50/50 workloads in regime #{idx} must receive equal rates ({ra} vs {rb})"
        );
        let overlap_start = (*sa).max(*sb);
        let overlap_end = (*ea).min(*eb);
        assert!(
            overlap_start < overlap_end,
            "mixed workloads in regime #{idx} MUST overlap in a shared measurement window: alpha=[{sa},{ea}], beta=[{sb},{eb}]"
        );
    }

    // Peak (0.9 * 500 = 450 req/s) sums both concurrent 225 req/s streams to 450 req/s;
    // Moderate (0.5 * 500 = 250 req/s) sums both concurrent 125 req/s streams to 250 req/s.
    let base_peak = artifact.blocks[0]
        .baseline_trials
        .iter()
        .find(|t| t.regime == cargo_tokio_tune::stats::Regime::Peak)
        .unwrap();
    let base_mod = artifact.blocks[0]
        .baseline_trials
        .iter()
        .find(|t| t.regime == cargo_tokio_tune::stats::Regime::Moderate)
        .unwrap();
    assert!((base_peak.goodput_rps - 450.0).abs() < 1e-3);
    assert!((base_mod.goodput_rps - 250.0).abs() < 1e-3);

    // If one concurrent workload fails, the runner waits for both, propagates CommandFailed,
    // and still tears down every provisioned instance.
    let fail_api = Arc::new(MockRealpathApi::new());
    struct SharedApi(Arc<MockRealpathApi>);
    impl LightsailApi for SharedApi {
        fn get_bundles(&self, r: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
            self.0.get_bundles(r)
        }
        fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
            self.0.get_regions()
        }
        fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
            self.0.create_instance(req)
        }
        fn get_instance(&self, r: &str, n: &str) -> Result<LightsailInstanceInfo, ProviderError> {
            self.0.get_instance(r, n)
        }
        fn get_instances(&self, r: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
            self.0.get_instances(r)
        }
        fn put_instance_public_ports(
            &self,
            r: &str,
            n: &str,
            p: &[LightsailPortRule],
        ) -> Result<(), ProviderError> {
            self.0.put_instance_public_ports(r, n, p)
        }
        fn delete_instance(&self, r: &str, n: &str) -> Result<(), ProviderError> {
            self.0.delete_instance(r, n)
        }
        fn get_instance_metric_data(
            &self,
            r: &str,
            n: &str,
            m: &str,
            p: u32,
            l: u64,
        ) -> Result<Vec<MetricDatapoint>, ProviderError> {
            self.0.get_instance_metric_data(r, n, m, p, l)
        }
        fn get_caller_identity(&self) -> Result<String, ProviderError> {
            self.0.get_caller_identity()
        }
    }
    let fail_err = run_lightsail_realpath_with_ssh_keys(
        SharedApi(Arc::clone(&fail_api)),
        LocalMixedRunner {
            inner: MockRealpathRunner::new(false),
            fail_path: Some("/beta".to_owned()),
        },
        &harness,
        &plan,
        &opts,
        dummy_keys(),
    )
    .unwrap_err();
    assert!(matches!(fail_err, ProviderError::CommandFailed { .. }));
    assert_eq!(fail_api.created.lock().unwrap().len(), 2);
    assert_eq!(fail_api.deleted.lock().unwrap().len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lightsail_realpath_enforces_duration_budget_deadline_with_cleanup_reserve_via_mock_clock() {
    let dir = temp_dir("duration-deadline");
    let cfg_path = dir.join("tokio-tune.toml");
    let profile_path = dir.join("profile.toml");
    let bin_tar = dir.join("bin.tar");
    fs::write(&bin_tar, b"dummy-tar").unwrap();
    fs::write(&profile_path, "schema_version = 2\n").unwrap();
    fs::write(
        &cfg_path,
        r#"
[target]
run = "./bin/ref-server --http 10.200.2.2:8080"
ready = { http = "http://10.200.2.2:8080/healthz" }
[[workload]]
name = "http"
driver = "http1"
target = "10.200.2.2:8080"
path = "/echo"
weight = 1.0
[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.02%" }
[slo]
p99 = "200ms"
[lightsail]
enabled = true
role_arn = "arn:aws:iam::111122223333:role/tokio-tune-lightsail-runner"
budget_usd = 10.0
max_egress_gb = 25.0
ttl = "4h"
[[lightsail.topology]]
name = "use1-hub"
server = { region = "us-east-1", bundle = "large_3_0" }
clients = [{ region = "eu-west-1", bundle = "medium_3_0", scenario = "cross_region" }]
"#,
    )
    .unwrap();

    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let ls_cfg = harness.lightsail.as_ref().unwrap();
    let plan = build_lightsail_plan(
        &MockRealpathApi::new(),
        ls_cfg,
        &LightsailPlanOptions {
            run_id: "ls-deadline".to_owned(),
            run_duration: Duration::from_secs(120),
            ..LightsailPlanOptions::default()
        },
    )
    .unwrap();
    let alloc = plan.allocation_for("use1-hub").unwrap();
    let dummy_keys = || {
        EphemeralSshKeys::from_pem_material(
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-client\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestClientKey test",
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-host\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey test",
        )
        .unwrap()
    };

    // 1. Duration budget <= cleanup_reserve MUST be rejected before provisioning.
    let mut too_short = LightsailRealpathOptions::new(
        "ls-deadline",
        "use1-hub",
        alloc.allocated_budget_usd,
        alloc.max_egress_gb,
        "203.0.113.10".parse::<IpAddr>().unwrap(),
        bin_tar.clone(),
    );
    too_short.profile_path = Some(profile_path.clone());
    too_short.run_duration_budget = Duration::from_secs(120);
    too_short.cleanup_reserve = Duration::from_secs(120);
    let err_short = run_lightsail_realpath_with_ssh_keys_and_clock(
        MockRealpathApi::new(),
        MockRealpathRunner::new(false),
        &harness,
        &plan,
        &too_short,
        dummy_keys(),
        || Duration::ZERO,
    )
    .unwrap_err();
    assert!(
        matches!(err_short, ProviderError::InvalidInput { ref field, .. } if field == "lightsail.run_duration_budget"),
        "expected budget <= cleanup_reserve rejection, got {err_short:?}"
    );

    // 2. Short approved duration (120s total, 30s cleanup reserve => 90s work cutoff)
    //    exhausted mid-way through default 4 blocks via deterministic mock clock:
    //    must abort with Timeout BEFORE work exceeds 90s and MUST tear down all
    //    instances with the full 30s cleanup reserve still remaining.
    let clock_secs = Arc::new(AtomicU64::new(0));
    let teardown_at_secs = Arc::new(Mutex::new(None::<u64>));
    let created_log = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let deleted_log = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let loadgen_calls = Arc::new(AtomicU64::new(0));

    struct ClockedApi {
        inner: MockRealpathApi,
        clock_secs: Arc<AtomicU64>,
        teardown_at_secs: Arc<Mutex<Option<u64>>>,
        created_log: Arc<Mutex<Vec<(String, String)>>>,
        deleted_log: Arc<Mutex<Vec<(String, String)>>>,
    }
    impl LightsailApi for ClockedApi {
        fn get_bundles(&self, r: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
            self.inner.get_bundles(r)
        }
        fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
            self.inner.get_regions()
        }
        fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
            self.created_log
                .lock()
                .unwrap()
                .push((req.region.clone(), req.instance_name.clone()));
            self.inner.create_instance(req)
        }
        fn get_instance(&self, r: &str, n: &str) -> Result<LightsailInstanceInfo, ProviderError> {
            self.inner.get_instance(r, n)
        }
        fn get_instances(&self, r: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
            self.inner.get_instances(r)
        }
        fn put_instance_public_ports(
            &self,
            r: &str,
            n: &str,
            p: &[LightsailPortRule],
        ) -> Result<(), ProviderError> {
            self.inner.put_instance_public_ports(r, n, p)
        }
        fn delete_instance(&self, r: &str, n: &str) -> Result<(), ProviderError> {
            let mut slot = self.teardown_at_secs.lock().unwrap();
            if slot.is_none() {
                *slot = Some(self.clock_secs.load(Ordering::SeqCst));
            }
            self.deleted_log
                .lock()
                .unwrap()
                .push((r.to_owned(), n.to_owned()));
            self.inner.delete_instance(r, n)
        }
        fn get_instance_metric_data(
            &self,
            r: &str,
            n: &str,
            m: &str,
            p: u32,
            l: u64,
        ) -> Result<Vec<MetricDatapoint>, ProviderError> {
            self.inner.get_instance_metric_data(r, n, m, p, l)
        }
        fn get_caller_identity(&self) -> Result<String, ProviderError> {
            self.inner.get_caller_identity()
        }
    }

    struct ClockedRunner {
        inner: MockRealpathRunner,
        clock_secs: Arc<AtomicU64>,
        loadgen_calls: Arc<AtomicU64>,
    }
    impl CommandRunner for ClockedRunner {
        fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            let remote = req.args.last().map(String::as_str).unwrap_or("");
            if remote.contains("tokio-tune-loadgen") {
                self.loadgen_calls.fetch_add(1, Ordering::SeqCst);
                // Each regime takes 10s on the mock clock.
                self.clock_secs.fetch_add(10, Ordering::SeqCst);
            }
            self.inner.run(req)
        }
    }

    let mut deadline_opts = LightsailRealpathOptions::new(
        "ls-deadline",
        "use1-hub",
        alloc.allocated_budget_usd,
        alloc.max_egress_gb,
        "203.0.113.10".parse::<IpAddr>().unwrap(),
        bin_tar,
    );
    deadline_opts.profile_path = Some(profile_path);
    deadline_opts.blocks = 4; // 4 blocks × 2 halves × 3 regimes = 24 regimes (240s > 90s work budget)
    deadline_opts.run_duration_budget = Duration::from_secs(120);
    deadline_opts.cleanup_reserve = Duration::from_secs(30);
    deadline_opts.trial_duration = Duration::from_secs(8);
    deadline_opts.trial_warmup = Duration::from_secs(2);
    deadline_opts.ready_poll_interval = Duration::ZERO;

    let clock_reader = Arc::clone(&clock_secs);
    let err = run_lightsail_realpath_with_ssh_keys_and_clock(
        ClockedApi {
            inner: MockRealpathApi::new(),
            clock_secs: Arc::clone(&clock_secs),
            teardown_at_secs: Arc::clone(&teardown_at_secs),
            created_log: Arc::clone(&created_log),
            deleted_log: Arc::clone(&deleted_log),
        },
        ClockedRunner {
            inner: MockRealpathRunner::new(false),
            clock_secs: Arc::clone(&clock_secs),
            loadgen_calls: Arc::clone(&loadgen_calls),
        },
        &harness,
        &plan,
        &deadline_opts,
        dummy_keys(),
        move || Duration::from_secs(clock_reader.load(Ordering::SeqCst)),
    )
    .unwrap_err();

    assert!(
        matches!(err, ProviderError::Timeout { ref command, timeout } if command.contains("reserved for cleanup") && timeout == Duration::from_secs(90)),
        "expected deadline Timeout preserving cleanup reserve, got {err:?}"
    );
    let ran_regimes = loadgen_calls.load(Ordering::SeqCst);
    assert!(
        ran_regimes > 0 && ran_regimes <= 9,
        "deadline must halt execution before completing all 24 regimes across 4 blocks (ran {ran_regimes})"
    );
    let first_delete = teardown_at_secs
        .lock()
        .unwrap()
        .expect("teardown must run after deadline abort");
    assert!(
        first_delete <= 90,
        "teardown started at {first_delete}s, violating the 30s cleanup reserve inside 120s budget"
    );
    let created = created_log.lock().unwrap();
    let deleted = deleted_log.lock().unwrap();
    assert_eq!(created.len(), 2);
    for inst in created.iter() {
        assert!(
            deleted.contains(inst),
            "every provisioned instance must be deleted on deadline abort: {inst:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lightsail_realpath_deadline_propagates_through_pending_provision_and_path_probe() {
    let dir = temp_dir("deadline-provision-probe");
    let cfg_path = dir.join("tokio-tune.toml");
    let profile_path = dir.join("profile.toml");
    let bin_tar = dir.join("bin.tar");
    fs::write(&bin_tar, b"dummy-tar").unwrap();
    fs::write(&profile_path, "schema_version = 2\n").unwrap();
    fs::write(
        &cfg_path,
        r#"
[target]
run = "./bin/ref-server --http 10.200.2.2:8080"
ready = { http = "http://10.200.2.2:8080/healthz" }
[[workload]]
name = "http"
driver = "http1"
target = "10.200.2.2:8080"
path = "/echo"
weight = 1.0
[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.02%" }
[slo]
p99 = "200ms"
[lightsail]
enabled = true
role_arn = "arn:aws:iam::111122223333:role/tokio-tune-lightsail-runner"
budget_usd = 10.0
max_egress_gb = 25.0
ttl = "4h"
[[lightsail.topology]]
name = "use1-hub"
server = { region = "us-east-1", bundle = "large_3_0" }
clients = [{ region = "eu-west-1", bundle = "medium_3_0", scenario = "cross_region" }]
"#,
    )
    .unwrap();

    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let ls_cfg = harness.lightsail.as_ref().unwrap();
    let plan = build_lightsail_plan(
        &MockRealpathApi::new(),
        ls_cfg,
        &LightsailPlanOptions {
            run_id: "ls-pend".to_owned(),
            run_duration: Duration::from_secs(120),
            ..LightsailPlanOptions::default()
        },
    )
    .unwrap();
    let alloc = plan.allocation_for("use1-hub").unwrap();
    let dummy_keys = || {
        EphemeralSshKeys::from_pem_material(
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-client\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestClientKey test",
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-host\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey test",
        )
        .unwrap()
    };

    // Case 1: Mock instance stays `pending` across the work deadline (work_budget = 90s inside
    // 120s total, 30s cleanup reserve). Even with default `ready_max_polls = 60` and 5s interval,
    // readiness polling MUST stop as soon as elapsed reaches 90s and immediately delete all
    // created instances with the full 30s cleanup reserve still available!
    let pend_clock = Arc::new(AtomicU64::new(85)); // 5s left before 90s work cutoff
    let pend_polls = Arc::new(AtomicU64::new(0));
    let pend_created = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let pend_deleted = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let pend_delete_at = Arc::new(Mutex::new(None::<u64>));

    struct PendingApi {
        inner: MockRealpathApi,
        clock: Arc<AtomicU64>,
        polls: Arc<AtomicU64>,
        created: Arc<Mutex<Vec<(String, String)>>>,
        deleted: Arc<Mutex<Vec<(String, String)>>>,
        delete_at: Arc<Mutex<Option<u64>>>,
    }
    impl LightsailApi for PendingApi {
        fn get_bundles(&self, r: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
            self.inner.get_bundles(r)
        }
        fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
            self.inner.get_regions()
        }
        fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
            self.created
                .lock()
                .unwrap()
                .push((req.region.clone(), req.instance_name.clone()));
            self.inner.create_instance(req)
        }
        fn get_instance(&self, r: &str, n: &str) -> Result<LightsailInstanceInfo, ProviderError> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            // Each readiness poll takes 5s on the mock clock and instance remains `pending`.
            self.clock.fetch_add(5, Ordering::SeqCst);
            let mut info = self.inner.get_instance(r, n)?;
            info.state = "pending".to_owned();
            info.public_ip = None;
            Ok(info)
        }
        fn get_instances(&self, r: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
            self.inner.get_instances(r)
        }
        fn put_instance_public_ports(
            &self,
            r: &str,
            n: &str,
            p: &[LightsailPortRule],
        ) -> Result<(), ProviderError> {
            self.inner.put_instance_public_ports(r, n, p)
        }
        fn delete_instance(&self, r: &str, n: &str) -> Result<(), ProviderError> {
            let mut slot = self.delete_at.lock().unwrap();
            if slot.is_none() {
                *slot = Some(self.clock.load(Ordering::SeqCst));
            }
            self.deleted
                .lock()
                .unwrap()
                .push((r.to_owned(), n.to_owned()));
            self.inner.delete_instance(r, n)
        }
        fn get_instance_metric_data(
            &self,
            r: &str,
            n: &str,
            m: &str,
            p: u32,
            l: u64,
        ) -> Result<Vec<MetricDatapoint>, ProviderError> {
            self.inner.get_instance_metric_data(r, n, m, p, l)
        }
        fn get_caller_identity(&self) -> Result<String, ProviderError> {
            self.inner.get_caller_identity()
        }
    }

    let mut pend_opts = LightsailRealpathOptions::new(
        "ls-pend",
        "use1-hub",
        alloc.allocated_budget_usd,
        alloc.max_egress_gb,
        "203.0.113.10".parse::<IpAddr>().unwrap(),
        bin_tar.clone(),
    );
    pend_opts.profile_path = Some(profile_path.clone());
    pend_opts.run_duration_budget = Duration::from_secs(120);
    pend_opts.cleanup_reserve = Duration::from_secs(30); // work cutoff = 90s
    pend_opts.ready_max_polls = 60;
    pend_opts.ready_poll_interval = Duration::from_secs(5); // would take 300s if unbounded!

    let pend_clock_r = Arc::clone(&pend_clock);
    let pend_err = run_lightsail_realpath_with_ssh_keys_and_clock(
        PendingApi {
            inner: MockRealpathApi::new(),
            clock: Arc::clone(&pend_clock),
            polls: Arc::clone(&pend_polls),
            created: Arc::clone(&pend_created),
            deleted: Arc::clone(&pend_deleted),
            delete_at: Arc::clone(&pend_delete_at),
        },
        MockRealpathRunner::new(false),
        &harness,
        &plan,
        &pend_opts,
        dummy_keys(),
        move || Duration::from_secs(pend_clock_r.load(Ordering::SeqCst)),
    )
    .unwrap_err();

    assert!(
        matches!(pend_err, ProviderError::Timeout { ref command, timeout } if command.contains("ready") && timeout == Duration::from_secs(90)),
        "pending instance must abort at 90s work cutoff without exhausting 60 polls, got {pend_err:?}"
    );
    assert_eq!(
        pend_polls.load(Ordering::SeqCst),
        1,
        "polling must stop immediately after crossing the 90s cutoff (no 5s sleep past deadline)"
    );
    assert_eq!(
        *pend_delete_at.lock().unwrap(),
        Some(90),
        "DeleteInstance cleanup must begin right at the 90s work cutoff, preserving all 30s of cleanup_reserve"
    );
    let p_created = pend_created.lock().unwrap();
    let p_deleted = pend_deleted.lock().unwrap();
    assert_eq!(p_created.len(), 2);
    for inst in p_created.iter() {
        assert!(p_deleted.contains(inst));
    }

    // Case 2: Multi-command path probe (`ping`, `mtr`, `ping -M do`, `chronyc`) receives
    // clamped command timeouts <= remaining work budget and aborts immediately when the
    // deadline expires mid-probe (never continuing to PMTU / chronyc / A/B blocks).
    type ObservedProbeCmds = Arc<Mutex<Vec<(String, Option<Duration>)>>>;
    let probe_clock = Arc::new(AtomicU64::new(80)); // 10s left before 90s work cutoff
    let observed_probe_cmds: ObservedProbeCmds = Arc::new(Mutex::new(Vec::new()));
    let probe_created = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let probe_deleted = Arc::new(Mutex::new(Vec::<(String, String)>::new()));

    struct ProbeClockRunner {
        inner: MockRealpathRunner,
        clock: Arc<AtomicU64>,
        observed: ObservedProbeCmds,
    }
    impl CommandRunner for ProbeClockRunner {
        fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            let remote = req.args.last().map(String::as_str).unwrap_or("");
            if remote.contains("ping -c")
                || remote.contains("mtr --report")
                || remote.contains("ping -M do")
                || remote.contains("chronyc tracking")
            {
                self.observed
                    .lock()
                    .unwrap()
                    .push((remote.to_owned(), req.timeout));
            }
            if remote.contains("ping -c") {
                // `ping -c` advances elapsed from 80s -> 88s (only 2s left!).
                self.clock.store(88, Ordering::SeqCst);
            } else if remote.contains("mtr --report") {
                // `mtr` pushes elapsed to 90s (work deadline reached!).
                self.clock.store(90, Ordering::SeqCst);
            }
            self.inner.run(req)
        }
    }

    struct ProbeTrackApi {
        inner: MockRealpathApi,
        created: Arc<Mutex<Vec<(String, String)>>>,
        deleted: Arc<Mutex<Vec<(String, String)>>>,
    }
    impl LightsailApi for ProbeTrackApi {
        fn get_bundles(&self, r: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
            self.inner.get_bundles(r)
        }
        fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
            self.inner.get_regions()
        }
        fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
            self.created
                .lock()
                .unwrap()
                .push((req.region.clone(), req.instance_name.clone()));
            self.inner.create_instance(req)
        }
        fn get_instance(&self, r: &str, n: &str) -> Result<LightsailInstanceInfo, ProviderError> {
            self.inner.get_instance(r, n)
        }
        fn get_instances(&self, r: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
            self.inner.get_instances(r)
        }
        fn put_instance_public_ports(
            &self,
            r: &str,
            n: &str,
            p: &[LightsailPortRule],
        ) -> Result<(), ProviderError> {
            self.inner.put_instance_public_ports(r, n, p)
        }
        fn delete_instance(&self, r: &str, n: &str) -> Result<(), ProviderError> {
            self.deleted
                .lock()
                .unwrap()
                .push((r.to_owned(), n.to_owned()));
            self.inner.delete_instance(r, n)
        }
        fn get_instance_metric_data(
            &self,
            r: &str,
            n: &str,
            m: &str,
            p: u32,
            l: u64,
        ) -> Result<Vec<MetricDatapoint>, ProviderError> {
            self.inner.get_instance_metric_data(r, n, m, p, l)
        }
        fn get_caller_identity(&self) -> Result<String, ProviderError> {
            self.inner.get_caller_identity()
        }
    }

    let mut probe_opts = LightsailRealpathOptions::new(
        "ls-pend",
        "use1-hub",
        alloc.allocated_budget_usd,
        alloc.max_egress_gb,
        "203.0.113.10".parse::<IpAddr>().unwrap(),
        bin_tar,
    );
    probe_opts.profile_path = Some(profile_path);
    probe_opts.run_duration_budget = Duration::from_secs(120);
    probe_opts.cleanup_reserve = Duration::from_secs(30); // work cutoff = 90s
    probe_opts.ready_poll_interval = Duration::ZERO;

    let probe_clock_r = Arc::clone(&probe_clock);
    let probe_err = run_lightsail_realpath_with_ssh_keys_and_clock(
        ProbeTrackApi {
            inner: MockRealpathApi::new(),
            created: Arc::clone(&probe_created),
            deleted: Arc::clone(&probe_deleted),
        },
        ProbeClockRunner {
            inner: MockRealpathRunner::new(false),
            clock: Arc::clone(&probe_clock),
            observed: Arc::clone(&observed_probe_cmds),
        },
        &harness,
        &plan,
        &probe_opts,
        dummy_keys(),
        move || Duration::from_secs(probe_clock_r.load(Ordering::SeqCst)),
    )
    .unwrap_err();

    assert!(
        matches!(probe_err, ProviderError::Timeout { timeout, .. } if timeout == Duration::from_secs(90)),
        "mid-probe deadline exhaustion must abort immediately with Timeout(90s), got {probe_err:?}"
    );
    let cmds = observed_probe_cmds.lock().unwrap();
    assert_eq!(
        cmds.len(),
        2,
        "only `ping -c` and `mtr` should have executed before 90s cutoff; PMTU & chronyc must not run: {cmds:?}"
    );
    assert!(
        cmds[0].0.contains("ping -c") && cmds[0].1 == Some(Duration::from_secs(10)),
        "ping -c timeout must be clamped to remaining 10s (not independent 30s): {:?}",
        cmds[0]
    );
    assert!(
        cmds[1].0.contains("mtr --report") && cmds[1].1 == Some(Duration::from_secs(2)),
        "mtr timeout must be clamped to remaining 2s (not independent 30s): {:?}",
        cmds[1]
    );
    assert_eq!(probe_created.lock().unwrap().len(), 2);
    assert_eq!(probe_deleted.lock().unwrap().len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lightsail_realpath_clamps_aws_cli_work_timeouts_and_uses_separate_cleanup_deadline() {
    let dir = temp_dir("aws-cli-timeout-clamp");
    let bin_tar = dir.join("bin.tar");
    fs::write(&bin_tar, b"fake-tar").unwrap();
    let profile_path = dir.join("profile.toml");
    fs::write(&profile_path, "schema_version = 2\n").unwrap();
    let cfg_path = dir.join("harness.toml");
    fs::write(
        &cfg_path,
        r#"
[target]
run = "./bin/ref-server --http 10.200.2.2:8080"
ready = { http = "http://10.200.2.2:8080/healthz" }
[[workload]]
name = "http"
driver = "http1"
target = "10.200.2.2:8080"
path = "/echo"
weight = 1.0
[[scenario]]
name = "cross_region"
netem = { delay = "40ms", jitter = "2ms", loss = "0.02%" }
[slo]
p99 = "200ms"
[lightsail]
enabled = true
role_arn = "arn:aws:iam::111122223333:role/tokio-tune-lightsail-runner"
budget_usd = 10.0
max_egress_gb = 25.0
ttl = "4h"
[[lightsail.topology]]
name = "use1-hub"
server = { region = "us-east-1", bundle = "large_3_0" }
clients = [{ region = "eu-west-1", bundle = "medium_3_0", scenario = "cross_region" }]
"#,
    )
    .unwrap();

    let harness = HarnessConfig::from_file(&cfg_path).unwrap();
    let ls_cfg = harness.lightsail.as_ref().unwrap();
    let plan = build_lightsail_plan(
        &MockRealpathApi::new(),
        ls_cfg,
        &LightsailPlanOptions {
            run_id: "ls-aws-clamp".to_owned(),
            run_duration: Duration::from_secs(120),
            ..LightsailPlanOptions::default()
        },
    )
    .unwrap();
    let alloc = plan.allocation_for("use1-hub").unwrap();
    let dummy_keys = || {
        EphemeralSshKeys::from_pem_material(
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-client\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestClientKey test",
            "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-host\n-----END OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey test",
        )
        .unwrap()
    };

    type RecordedAwsCalls = Arc<Mutex<Vec<(String, Option<Duration>)>>>;

    #[derive(Clone)]
    struct RecordingAwsRunner {
        clock: Arc<AtomicU64>,
        recorded: RecordedAwsCalls,
        pending_mode: bool,
        delete_count: Arc<AtomicU64>,
    }

    impl CommandRunner for RecordingAwsRunner {
        fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            assert_eq!(req.program, "aws");
            let op = req.args.get(1).cloned().unwrap_or_default();
            self.recorded
                .lock()
                .unwrap()
                .push((op.clone(), req.timeout));

            let region = req
                .args
                .windows(2)
                .find(|w| w[0] == "--region")
                .map(|w| w[1].as_str())
                .unwrap_or("us-east-1");
            let instance_name = req
                .args
                .windows(2)
                .find(|w| w[0] == "--instance-name")
                .map(|w| w[1].as_str())
                .unwrap_or("tt-inst");

            let stdout = match op.as_str() {
                "get-bundles" => r#"{"bundles":[{"bundleId":"large_3_0","price":44.0,"cpuCount":2,"ramSizeInGb":8.0,"diskSizeInGb":160,"transferPerMonthInGb":5120,"isActive":true,"supportedPlatforms":["LINUX_UNIX"]},{"bundleId":"medium_3_0","price":24.0,"cpuCount":2,"ramSizeInGb":4.0,"diskSizeInGb":80,"transferPerMonthInGb":4096,"isActive":true,"supportedPlatforms":["LINUX_UNIX"]}]}"#.to_owned(),
                "create-instances" | "put-instance-public-ports" => r#"{"operations":[]}"#.to_owned(),
                "get-instance" => {
                    if self.pending_mode {
                        // Consume the final 1s of work budget while returning `pending`.
                        self.clock.store(90, Ordering::SeqCst);
                        format!(
                            r#"{{"instance":{{"name":"{instance_name}","bundleId":"large_3_0","blueprintId":"ubuntu_24_04","location":{{"regionName":"{region}","availabilityZone":"{region}a"}},"state":{{"name":"pending"}},"createdAt":"2026-12-01T12:00:00Z","tags":[{{"key":"tokio-tune","value":"true"}}]}}}}"#
                        )
                    } else {
                        let pub_ip = if instance_name.ends_with("-srv") {
                            "198.51.100.10"
                        } else {
                            "198.51.100.20"
                        };
                        format!(
                            r#"{{"instance":{{"name":"{instance_name}","bundleId":"large_3_0","blueprintId":"ubuntu_24_04","location":{{"regionName":"{region}","availabilityZone":"{region}a"}},"state":{{"name":"running"}},"publicIpAddress":"{pub_ip}","privateIpAddress":"10.0.0.10","createdAt":"2026-12-01T12:00:00Z","tags":[{{"key":"tokio-tune","value":"true"}}]}}}}"#
                        )
                    }
                }
                "get-instances" => r#"{"instances":[]}"#.to_owned(),
                "delete-instance" => {
                    let nth = self.delete_count.fetch_add(1, Ordering::SeqCst);
                    if self.pending_mode && nth == 0 {
                        // First deletion consumes 15s of the 30s cleanup reserve (90s -> 105s).
                        self.clock.store(105, Ordering::SeqCst);
                    } else if !self.pending_mode && nth == 0 {
                        // Simulate total budget overrun before second teardown deletion (90s -> 125s).
                        self.clock.store(125, Ordering::SeqCst);
                    }
                    r#"{"operations":[]}"#.to_owned()
                }
                other => panic!("unexpected AWS CLI subcommand in test: {other} ({:?})", req.args),
            };
            Ok(ExecOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            })
        }
    }

    // Case A: Real `AwsCliLightsailClient` (default 60s timeout) with 120s total budget,
    // 30s cleanup reserve (90s work cutoff), starting at elapsed = 89s (1s of work left).
    // Every work-phase AWS call (`get-bundles`, `create-instances`, `get-instance`) MUST
    // clamp its ExecRequest timeout to 1s (NOT 60s), and error-path `delete-instance`
    // calls MUST run on the separate cleanup deadline (30s, then 15s after 15s elapses).
    let clock_a = Arc::new(AtomicU64::new(89));
    let recorded_a: RecordedAwsCalls = Arc::new(Mutex::new(Vec::new()));
    let aws_runner_a = RecordingAwsRunner {
        clock: Arc::clone(&clock_a),
        recorded: Arc::clone(&recorded_a),
        pending_mode: true,
        delete_count: Arc::new(AtomicU64::new(0)),
    };
    let api_a = AwsCliLightsailClient::with_runner(aws_runner_a);

    let mut opts_a = LightsailRealpathOptions::new(
        "ls-aws-clamp",
        "use1-hub",
        alloc.allocated_budget_usd,
        alloc.max_egress_gb,
        "203.0.113.10".parse::<IpAddr>().unwrap(),
        bin_tar.clone(),
    );
    opts_a.profile_path = Some(profile_path.clone());
    opts_a.run_duration_budget = Duration::from_secs(120);
    opts_a.cleanup_reserve = Duration::from_secs(30); // work cutoff = 90s
    opts_a.ready_max_polls = 5;
    opts_a.ready_poll_interval = Duration::from_secs(5);

    let clock_a_r = Arc::clone(&clock_a);
    let err_a = run_lightsail_realpath_with_ssh_keys_and_clock(
        api_a,
        MockRealpathRunner::new(false),
        &harness,
        &plan,
        &opts_a,
        dummy_keys(),
        move || Duration::from_secs(clock_a_r.load(Ordering::SeqCst)),
    )
    .unwrap_err();

    assert!(
        matches!(err_a, ProviderError::Timeout { timeout, .. } if timeout == Duration::from_secs(90)),
        "pending GetInstance crossing 90s work cutoff must fail with Timeout(90s), got {err_a:?}"
    );

    let calls_a = recorded_a.lock().unwrap();
    let work_calls_a: Vec<&(String, Option<Duration>)> = calls_a
        .iter()
        .filter(|(op, _)| op != "delete-instance")
        .collect();
    assert!(
        work_calls_a.iter().any(|(op, _)| op == "get-bundles")
            && work_calls_a.iter().any(|(op, _)| op == "create-instances")
            && work_calls_a.iter().any(|(op, _)| op == "get-instance"),
        "expected get-bundles, create-instances, and get-instance calls, got {work_calls_a:?}"
    );
    for (op, timeout) in &work_calls_a {
        assert_eq!(
            *timeout,
            Some(Duration::from_secs(1)),
            "work-phase AWS `{op}` started with 1s remaining MUST clamp timeout to 1s (not 60s), got {timeout:?}"
        );
    }
    let delete_calls_a: Vec<&(String, Option<Duration>)> = calls_a
        .iter()
        .filter(|(op, _)| op == "delete-instance")
        .collect();
    assert_eq!(
        delete_calls_a.len(),
        2,
        "both created instances must be deleted under cleanup deadline: {delete_calls_a:?}"
    );
    assert_eq!(
        delete_calls_a[0].1,
        Some(Duration::from_secs(30)),
        "first delete-instance at elapsed=90s must use full 30s cleanup deadline, got {:?}",
        delete_calls_a[0]
    );
    assert_eq!(
        delete_calls_a[1].1,
        Some(Duration::from_secs(15)),
        "second delete-instance at elapsed=105s must clamp to remaining 15s cleanup deadline, got {:?}",
        delete_calls_a[1]
    );

    // Case B: Provision succeeds with 2s work remaining (elapsed = 88s); remote deploy
    // advances clock to 90s so post-provision `teardown()` runs `get-instances` and
    // `delete-instance` under the independent cleanup deadline (including bounded 5s
    // overrun fallback if total_budget is already exceeded so cleanup never skips or hangs 60s).
    let clock_b = Arc::new(AtomicU64::new(88));
    let recorded_b: RecordedAwsCalls = Arc::new(Mutex::new(Vec::new()));
    let aws_runner_b = RecordingAwsRunner {
        clock: Arc::clone(&clock_b),
        recorded: Arc::clone(&recorded_b),
        pending_mode: false,
        delete_count: Arc::new(AtomicU64::new(0)),
    };
    let api_b = AwsCliLightsailClient::with_runner(aws_runner_b);

    struct ExhaustOnFirstRemoteRunner {
        clock: Arc<AtomicU64>,
    }
    impl CommandRunner for ExhaustOnFirstRemoteRunner {
        fn run(&self, _req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
            self.clock.store(90, Ordering::SeqCst);
            Ok(ExecOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    let clock_b_r = Arc::clone(&clock_b);
    let err_b = run_lightsail_realpath_with_ssh_keys_and_clock(
        api_b,
        ExhaustOnFirstRemoteRunner {
            clock: Arc::clone(&clock_b),
        },
        &harness,
        &plan,
        &opts_a,
        dummy_keys(),
        move || Duration::from_secs(clock_b_r.load(Ordering::SeqCst)),
    )
    .unwrap_err();

    assert!(
        matches!(err_b, ProviderError::Timeout { timeout, .. } if timeout == Duration::from_secs(90)),
        "post-provision work exhaustion must abort with Timeout(90s), got {err_b:?}"
    );
    let calls_b = recorded_b.lock().unwrap();
    for (op, timeout) in calls_b.iter() {
        match op.as_str() {
            "get-bundles" | "create-instances" | "get-instance" | "put-instance-public-ports" => {
                assert_eq!(
                    *timeout,
                    Some(Duration::from_secs(2)),
                    "work-phase AWS `{op}` started at elapsed=88s must clamp to 2s, got {timeout:?}"
                );
            }
            "get-instances" => {
                assert_eq!(
                    *timeout,
                    Some(Duration::from_secs(30)),
                    "teardown get-instances at elapsed=90s must use 30s cleanup deadline, got {timeout:?}"
                );
            }
            _ => {}
        }
    }
    let delete_calls_b: Vec<&(String, Option<Duration>)> = calls_b
        .iter()
        .filter(|(op, _)| op == "delete-instance")
        .collect();
    assert_eq!(delete_calls_b.len(), 2);
    assert_eq!(delete_calls_b[0].1, Some(Duration::from_secs(30)));
    assert_eq!(
        delete_calls_b[1].1,
        Some(Duration::from_secs(5)),
        "delete-instance after total_budget overrun (elapsed=125s) must use bounded 5s overrun fallback (not 60s), got {:?}",
        delete_calls_b[1]
    );

    let _ = fs::remove_dir_all(&dir);
}
