//! Phase 5 / P5.1 integration tests: AWS Lightsail provider, live-pricing
//! `lightsail-plan` (matrix-wide budget & egress caps + orphan exposure),
//! per-job live re-estimation abort, creation-time tag validation, strict host
//! CIDR firewall scoping, ephemeral SSH (`StrictHostKeyChecking=yes`), error-path
//! `DeleteInstance` cleanup, `AwsCliLightsailClient` wire parsing, and static
//! verification of `docs/aws/` OIDC/IAM/Budgets templates (`docs/design.md`
//! §10.2–§10.5, §10.7).

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cargo_tokio_tune::cli::run_with_args;
use cargo_tokio_tune::harness_config::HarnessConfig;
use cargo_tokio_tune::lightsail::{
    ALLOWED_LIGHTSAIL_TAG_KEYS, AppPortProtocol, AppPortSpec, AwsCliLightsailClient,
    CreateInstanceRequest, EphemeralSshKeys, LightsailApi, LightsailBundle, LightsailInstanceInfo,
    LightsailPlanManifest, LightsailPlanOptions, LightsailPortRule, LightsailProvider,
    LightsailProviderConfig, LightsailTag, MetricDatapoint, StaticBundleCatalogApi,
    build_creation_tags, build_lightsail_plan, build_posix_remote_command, build_scoped_port_rules,
    default_app_ports, derive_app_ports_from_harness, parse_aws_bundles_json,
    parse_aws_regions_json, parse_aws_timestamp_secs, parse_remote_fingerprint,
    validate_creation_tags,
};
use cargo_tokio_tune::provider::{
    CommandRunner, ExecOutput, ExecRequest, FileTransfer, NodeHandle, NodeRole, Provider,
    ProviderError, TopologySpec,
};
use semver::Version;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tt-p51-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_two_topology_harness(budget_usd: f64, max_egress_gb: f64) -> HarnessConfig {
    let raw = format!(
        r#"
[target]
run = "./bin/ref-server --quic 0.0.0.0:4433 --grpc 0.0.0.0:50051 --http 0.0.0.0:8080"
ready = {{ tcp = "127.0.0.1:8080" }}

[[workload]]
name = "quic"
driver = "quinn"
target = "10.200.2.2:4433"
weight = 0.5

[[workload]]
name = "grpc"
driver = "grpc"
target = "http://10.200.2.2:50051"
method = "api.V1/Get"
weight = 0.3

[[workload]]
name = "http"
driver = "http1"
target = "http://10.200.2.2:8080"
path = "/ping"
weight = 0.2

[[scenario]]
name = "lan"
netem = {{}}

[slo]
p99 = "180ms"

[lightsail]
enabled = true
role_arn = "arn:aws:iam::123456789012:role/tokio-tune-lightsail"
budget_usd = {budget_usd}
ttl = "4h"
max_egress_gb = {max_egress_gb}
blueprint = "ubuntu_24_04"
ip_address_type = "dualstack"

[[lightsail.topology]]
name = "use1-hub"
server = {{ region = "us-east-1", bundle = "large_3_0" }}
clients = [
  {{ region = "us-east-1", bundle = "medium_3_0", scenario = "same_region" }},
  {{ region = "eu-west-1", bundle = "medium_3_0", scenario = "cross_region_far" }},
]

[[lightsail.topology]]
name = "euw1-hub"
server = {{ region = "eu-west-1", bundle = "large_3_0" }}
clients = [
  {{ region = "eu-west-1", bundle = "medium_3_0", scenario = "same_region" }},
  {{ region = "ap-northeast-1", bundle = "medium_3_0", scenario = "intercontinental" }},
]
"#
    );
    HarnessConfig::from_toml_str(&raw).unwrap()
}

fn live_bundles(large_monthly: f64, medium_monthly: f64) -> Vec<LightsailBundle> {
    vec![
        LightsailBundle {
            bundle_id: "large_3_0".to_owned(),
            price_usd_monthly: large_monthly,
            cpu_count: 2,
            ram_size_gb: 8.0,
            disk_size_gb: 160,
            transfer_per_month_gb: 5120,
            is_active: true,
            supported_platforms: vec!["LINUX_UNIX".to_owned()],
        },
        LightsailBundle {
            bundle_id: "medium_3_0".to_owned(),
            price_usd_monthly: medium_monthly,
            cpu_count: 2,
            ram_size_gb: 4.0,
            disk_size_gb: 80,
            transfer_per_month_gb: 4096,
            is_active: true,
            supported_platforms: vec!["LINUX_UNIX".to_owned()],
        },
    ]
}

fn test_ssh_keys() -> EphemeralSshKeys {
    EphemeralSshKeys::from_pem_material(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST_CLIENT_PRIV\n-----END OPENSSH PRIVATE KEY-----",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTCLIENTPUB tokio-tune-test-client",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST_HOST_PRIV\n-----END OPENSSH PRIVATE KEY-----",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTHOSTPUB tokio-tune-test-host",
    )
    .unwrap()
}

#[derive(Default)]
struct MockApiState {
    regions: Vec<String>,
    bundles_by_region: BTreeMap<String, Vec<LightsailBundle>>,
    created: Vec<CreateInstanceRequest>,
    instances: BTreeMap<(String, String), LightsailInstanceInfo>,
    port_rules: BTreeMap<(String, String), Vec<LightsailPortRule>>,
    deleted: Vec<(String, String)>,
    fail_create_after: Option<usize>,
    fail_put_ports_on: Option<String>,
    fail_get_instances_regions: std::collections::BTreeSet<String>,
    fail_delete_on: std::collections::BTreeSet<String>,
    next_ip_octet: u8,
}

struct MockLightsailApi {
    state: Mutex<MockApiState>,
}

impl MockLightsailApi {
    fn new(large_monthly: f64, medium_monthly: f64) -> Self {
        let regions = vec![
            "us-east-1".to_owned(),
            "us-east-2".to_owned(),
            "eu-west-1".to_owned(),
            "ap-northeast-1".to_owned(),
        ];
        let mut bundles_by_region = BTreeMap::new();
        for reg in &regions {
            bundles_by_region.insert(reg.clone(), live_bundles(large_monthly, medium_monthly));
        }
        Self {
            state: Mutex::new(MockApiState {
                regions,
                bundles_by_region,
                next_ip_octet: 10,
                ..MockApiState::default()
            }),
        }
    }
}

impl LightsailApi for MockLightsailApi {
    fn get_bundles(&self, region: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
        let g = self.state.lock().unwrap();
        g.bundles_by_region
            .get(region)
            .cloned()
            .ok_or_else(|| ProviderError::InvalidInput {
                field: "region".to_owned(),
                reason: format!("unknown region `{region}`"),
            })
    }

    fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
        Ok(self.state.lock().unwrap().regions.clone())
    }

    fn create_instance(&self, req: &CreateInstanceRequest) -> Result<(), ProviderError> {
        req.validate()?;
        let mut g = self.state.lock().unwrap();
        if let Some(limit) = g.fail_create_after
            && g.created.len() >= limit
        {
            return Err(ProviderError::Telemetry {
                reason: format!(
                    "simulated AWS CreateInstances failure on `{}`",
                    req.instance_name
                ),
            });
        }
        let oct = g.next_ip_octet;
        g.next_ip_octet = g.next_ip_octet.wrapping_add(1);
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
            public_ip: Some(format!("198.51.100.{oct}")),
            private_ip: Some(format!("10.10.0.{oct}")),
            ipv6_addresses: vec![format!("2001:db8::{oct}")],
            created_at_unix_secs: Some(1_700_000_000),
            tags,
        };
        g.instances
            .insert((req.region.clone(), req.instance_name.clone()), info);
        g.created.push(req.clone());
        Ok(())
    }

    fn get_instance(
        &self,
        region: &str,
        name: &str,
    ) -> Result<LightsailInstanceInfo, ProviderError> {
        let g = self.state.lock().unwrap();
        g.instances
            .get(&(region.to_owned(), name.to_owned()))
            .cloned()
            .ok_or_else(|| ProviderError::Telemetry {
                reason: format!("instance `{name}` not found in `{region}`"),
            })
    }

    fn get_instances(&self, region: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
        let g = self.state.lock().unwrap();
        if g.fail_get_instances_regions.contains(region) {
            return Err(ProviderError::Telemetry {
                reason: format!("ThrottlingException calling GetInstances in `{region}`"),
            });
        }
        Ok(g.instances
            .iter()
            .filter(|((r, _), _)| r == region)
            .map(|(_, info)| info.clone())
            .collect())
    }

    fn put_instance_public_ports(
        &self,
        region: &str,
        name: &str,
        ports: &[LightsailPortRule],
    ) -> Result<(), ProviderError> {
        for p in ports {
            p.validate()?;
        }
        let mut g = self.state.lock().unwrap();
        if g.fail_put_ports_on.as_deref() == Some(name) {
            return Err(ProviderError::Telemetry {
                reason: format!("simulated PutInstancePublicPorts failure on `{name}`"),
            });
        }
        g.port_rules
            .insert((region.to_owned(), name.to_owned()), ports.to_vec());
        Ok(())
    }

    fn delete_instance(&self, region: &str, name: &str) -> Result<(), ProviderError> {
        let mut g = self.state.lock().unwrap();
        if g.fail_delete_on.contains(name) {
            return Err(ProviderError::Telemetry {
                reason: format!("simulated DeleteInstance throttling on `{name}`"),
            });
        }
        g.instances.remove(&(region.to_owned(), name.to_owned()));
        g.deleted.push((region.to_owned(), name.to_owned()));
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
        Ok(vec![MetricDatapoint {
            timestamp_unix_secs: 1_700_000_060,
            average: Some(98.5),
            minimum: Some(97.0),
            maximum: Some(100.0),
        }])
    }

    fn get_caller_identity(&self) -> Result<String, ProviderError> {
        Ok("123456789012".to_owned())
    }
}

struct RecordingRunner {
    calls: Mutex<Vec<ExecRequest>>,
    stdout_override: Mutex<BTreeMap<String, String>>,
}

impl RecordingRunner {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            stdout_override: Mutex::new(BTreeMap::new()),
        }
    }

    fn set_stdout(&self, contains: &str, out: &str) {
        self.stdout_override
            .lock()
            .unwrap()
            .insert(contains.to_owned(), out.to_owned());
    }
}

impl CommandRunner for RecordingRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        self.calls.lock().unwrap().push(req.clone());
        let joined = format!("{} {}", req.program, req.args.join(" "));
        let stdout = self
            .stdout_override
            .lock()
            .unwrap()
            .iter()
            .find(|(needle, _)| joined.contains(needle.as_str()))
            .map(|(_, val)| val.clone())
            .unwrap_or_default();
        Ok(ExecOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    }
}

#[test]
fn matrix_wide_budget_abort_orphan_exposure_egress_allocation_and_cli() {
    let dir = temp_dir("matrix-budget");

    // Expensive bundles + large egress cap so EACH topology alone is < $20,
    // while BOTH topologies summed exceed `budget_usd = 20.0`!
    // large=$44/mo, medium=$24/mo; orphan_hours = ceil((4h + 1h + 0.5h) = 5.5h) = 6h.
    // With max_egress_gb = 300 GB split 150 GB per topology (75 GB server + 75 GB client),
    // prorated 2h allowances are ~14 GB (server) and ~11.2 GB (client), so egress overage
    // is ~125 GB * $0.09 ≈ $11.23/topology -> ~$12.00/topology -> ~$24.00 total > $20.00!
    let harness_tight = sample_two_topology_harness(20.0, 300.0);
    let api = MockLightsailApi::new(44.0, 24.0);
    let opts = LightsailPlanOptions {
        run_id: "ls-matrix-1".to_owned(),
        run_duration: Duration::from_secs(5400), // 1.5h -> 2h billed normal
        ..LightsailPlanOptions::default()
    };

    let ls_tight = harness_tight.lightsail.as_ref().unwrap();
    let plan_over = build_lightsail_plan(&api, ls_tight, &opts).unwrap();
    assert_eq!(plan_over.topologies.len(), 2);
    assert_eq!(plan_over.orphan_exposure_hours, 6.0);
    assert!(
        plan_over
            .topologies
            .iter()
            .all(|t| t.estimated_usd < ls_tight.budget_usd),
        "each individual topology must be < budget_usd to verify matrix-wide summing: {:#?}",
        plan_over.topologies
    );
    assert!(
        plan_over.total_estimated_usd > ls_tight.budget_usd,
        "summed total ({:.2}) must exceed budget_usd ({:.2})",
        plan_over.total_estimated_usd,
        ls_tight.budget_usd
    );
    assert!(!plan_over.within_budget);
    assert!(plan_over.abort_reason.is_some());
    assert!(plan_over.enforce_budget().is_err());

    let summary_over = plan_over.render_approval_summary_md();
    assert!(summary_over.contains("Over budget"));
    assert!(summary_over.contains("use1-hub"));
    assert!(summary_over.contains("euw1-hub"));

    // Now raise `budget_usd` to $35.0 -> within budget, allocations sum <= budget_usd,
    // and max_egress_gb allocations sum <= max_egress_gb!
    let harness_ok = sample_two_topology_harness(35.0, 300.0);
    let ls_ok = harness_ok.lightsail.as_ref().unwrap();
    let plan_ok = build_lightsail_plan(&api, ls_ok, &opts).unwrap();
    assert!(plan_ok.within_budget);
    plan_ok.enforce_budget().unwrap();
    let sum_alloc: f64 = plan_ok
        .topologies
        .iter()
        .map(|t| t.allocated_budget_usd)
        .sum();
    let sum_egress: f64 = plan_ok.topologies.iter().map(|t| t.max_egress_gb).sum();
    assert!(
        sum_alloc <= ls_ok.budget_usd + 1e-6,
        "sum of per-job allocations ({sum_alloc:.2}) must be <= budget_usd"
    );
    assert!(
        (sum_egress - ls_ok.max_egress_gb).abs() < 1e-6,
        "sum of per-job egress caps ({sum_egress:.2}) must equal max_egress_gb"
    );
    let summary_ok = plan_ok.render_approval_summary_md();
    assert!(summary_ok.contains("Within budget"));

    // Verify `cargo tokio-tune lightsail-plan` CLI with offline `--bundles-json`
    // in both strict abort mode (over budget -> error) and `--skip-over-budget` + `--gha-output`.
    let cfg_tight_path = dir.join("tight.toml");
    let bundles_path = dir.join("bundles.json");
    let plan_out = dir.join("lightsail-plan.json");
    let summary_out = dir.join("summary.md");
    fs::write(
        &cfg_tight_path,
        toml::to_string_pretty(&harness_tight).unwrap(),
    )
    .unwrap();
    fs::write(
        &bundles_path,
        serde_json::json!({
            "bundles": [
                {
                    "bundleId": "large_3_0",
                    "price": 44.0,
                    "cpuCount": 2,
                    "ramSizeInGb": 8.0,
                    "diskSizeInGb": 160,
                    "transferPerMonthInGb": 5120,
                    "isActive": true,
                    "supportedPlatforms": ["LINUX_UNIX"]
                },
                {
                    "bundleId": "medium_3_0",
                    "price": 24.0,
                    "cpuCount": 2,
                    "ramSizeInGb": 4.0,
                    "diskSizeInGb": 80,
                    "transferPerMonthInGb": 4096,
                    "isActive": true,
                    "supportedPlatforms": ["LINUX_UNIX"]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    // Strict mode fails when summed spend > budget_usd:
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let cli_err = run_with_args(
        [
            "cargo-tokio-tune",
            "lightsail-plan",
            "--config",
            cfg_tight_path.to_str().unwrap(),
            "--run-id",
            "cli-ls-over",
            "--bundles-json",
            bundles_path.to_str().unwrap(),
            "--out",
            plan_out.to_str().unwrap(),
            "--summary-out",
            summary_out.to_str().unwrap(),
        ],
        &mut out_buf,
        &mut err_buf,
    );
    assert!(
        cli_err.is_err(),
        "strict lightsail-plan must abort over budget"
    );
    assert!(summary_out.exists());
    let loaded = LightsailPlanManifest::from_file(&plan_out).unwrap();
    assert!(!loaded.within_budget);

    // `--skip-over-budget --gha-output` exits 0 with `within_budget=false` for workflow gating:
    out_buf.clear();
    err_buf.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "lightsail-plan",
            "--config",
            cfg_tight_path.to_str().unwrap(),
            "--run-id",
            "cli-ls-skip",
            "--bundles-json",
            bundles_path.to_str().unwrap(),
            "--out",
            plan_out.to_str().unwrap(),
            "--gha-output",
            "--skip-over-budget",
        ],
        &mut out_buf,
        &mut err_buf,
    )
    .unwrap();
    let gha_stdout = String::from_utf8(out_buf).unwrap();
    assert!(gha_stdout.contains("within_budget=false"));
    assert!(gha_stdout.contains("matrix=["));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn per_job_live_reestimate_aborts_before_create_instances() {
    let harness = sample_two_topology_harness(40.0, 200.0);
    // Suppose lightsail-plan approved $2.50 for `use1-hub`, then live pricing spikes
    // (or egress cap pushes live re-estimate above $2.50): provision MUST abort
    // BEFORE issuing any CreateInstances call!
    let api = MockLightsailApi::new(200.0, 120.0);
    let runner = RecordingRunner::new();
    let mut cfg = LightsailProviderConfig::from_harness(
        &harness,
        "use1-hub",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        None,
    )
    .unwrap();
    cfg.per_job_allocation_usd = Some(2.50);
    cfg.per_job_max_egress_gb = Some(100.0);
    cfg.ready_poll_interval = Duration::ZERO;

    let provider = LightsailProvider::with_ssh_keys(api, runner, cfg, test_ssh_keys()).unwrap();
    let topo_spec = TopologySpec::new(
        "reest-abort-1",
        vec![0],
        vec![1],
        harness.scenarios[0].clone(),
    );
    let err = provider.provision(&topo_spec).unwrap_err();
    assert!(
        matches!(err, ProviderError::InvalidInput { ref field, ref reason }
            if field == "lightsail.allocation" && reason.contains("aborting before CreateInstances")),
        "expected per-job re-estimate abort error, got {err:?}"
    );
    assert!(
        provider.api().state.lock().unwrap().created.is_empty(),
        "ZERO CreateInstances calls may occur when live re-estimate exceeds per-job allocation"
    );
}

#[test]
fn tags_firewall_cidrs_ephemeral_ssh_push_fingerprint_and_teardown_lifecycle() {
    // 1. Creation-time tag validation invariants (§10.5):
    let valid_tags = build_creation_tags("run-42", "use1-hub", 1_800_000_000).unwrap();
    assert_eq!(valid_tags.len(), ALLOWED_LIGHTSAIL_TAG_KEYS.len());
    validate_creation_tags(&valid_tags).unwrap();

    // Missing required tag -> rejected:
    assert!(validate_creation_tags(&valid_tags[..3]).is_err());
    // Extra unallowed tag -> rejected:
    let mut extra = valid_tags.clone();
    extra.push(LightsailTag {
        key: "owner".to_owned(),
        value: "attacker".to_owned(),
    });
    assert!(validate_creation_tags(&extra).is_err());
    // tokio-tune != "true" -> rejected:
    let mut bad_owned = valid_tags.clone();
    bad_owned[0].value = "false".to_owned();
    assert!(validate_creation_tags(&bad_owned).is_err());

    // 2. Strict host-CIDR firewall validation invariants (§10.4):
    let runner_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    assert!(
        build_scoped_port_rules(
            NodeRole::Server,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))],
            &default_app_ports()
        )
        .is_err(),
        "0.0.0.0 runner IP must be rejected"
    );
    assert!(
        build_scoped_port_rules(
            NodeRole::Server,
            runner_ip,
            &[IpAddr::V6(Ipv6Addr::UNSPECIFIED)],
            &default_app_ports()
        )
        .is_err(),
        ":: client IP must be rejected"
    );
    assert!(
        LightsailPortRule {
            from_port: 22,
            to_port: 22,
            protocol: AppPortProtocol::Tcp,
            cidrs: vec!["0.0.0.0/0".to_owned()],
            ipv6_cidrs: Vec::new(),
        }
        .validate()
        .is_err()
    );
    assert!(
        LightsailPortRule {
            from_port: 4433,
            to_port: 4433,
            protocol: AppPortProtocol::Udp,
            cidrs: vec!["198.51.100.0/24".to_owned()],
            ipv6_cidrs: Vec::new(),
        }
        .validate()
        .is_err(),
        "non-/32 CIDR must be rejected"
    );
    assert!(
        build_scoped_port_rules(
            NodeRole::Server,
            runner_ip,
            &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))],
            &[AppPortSpec {
                protocol: AppPortProtocol::Tcp,
                port: 22,
            }]
        )
        .is_err(),
        "SSH 22/tcp must never be opened to client IPs via app_ports"
    );

    // 3. Full provision -> fingerprint -> exec -> push_and_extract_bin_tar -> teardown:
    let harness = sample_two_topology_harness(40.0, 50.0);
    let api = MockLightsailApi::new(44.0, 24.0);
    let runner = RecordingRunner::new();
    runner.set_stdout(
        "ARCH=$(uname -m)",
        "ARCH=x86_64\nCPUS=2\nKERNEL=6.8.0-1018-aws\nVENDOR=GenuineIntel\nMODEL=Intel Xeon Platinum 8259CL\nNUMA=1\nL3=36608K\n",
    );

    let mut cfg =
        LightsailProviderConfig::from_harness(&harness, "use1-hub", runner_ip, None).unwrap();
    cfg.per_job_allocation_usd = Some(15.0);
    cfg.per_job_max_egress_gb = Some(25.0);
    cfg.ready_poll_interval = Duration::ZERO;

    let provider = LightsailProvider::with_ssh_keys(api, runner, cfg, test_ssh_keys()).unwrap();
    let topo_spec = TopologySpec::new("run-ok-1", vec![0], vec![1], harness.scenarios[0].clone());

    let est = provider
        .estimate_cost(&topo_spec, Duration::from_secs(3600))
        .unwrap();
    assert!(est.estimated_usd > 0.0 && est.estimated_usd < 15.0);

    let nodes = provider.provision(&topo_spec).unwrap();
    assert_eq!(nodes.clients.len(), 2);

    // Verify same-region client targets server private IP; cross-region client targets public IP (§10.3/§10.4).
    let srv_priv = nodes.server.metadata.get("private_ip").unwrap();
    let srv_pub = nodes.server.metadata.get("public_ip").unwrap();
    let same_reg_client = nodes
        .clients
        .iter()
        .find(|c| c.metadata.get("scenario").map(String::as_str) == Some("same_region"))
        .unwrap();
    let cross_reg_client = nodes
        .clients
        .iter()
        .find(|c| c.metadata.get("scenario").map(String::as_str) == Some("cross_region_far"))
        .unwrap();
    assert_eq!(
        same_reg_client.metadata.get("target_server_ip"),
        Some(srv_priv)
    );
    assert_eq!(
        cross_reg_client.metadata.get("target_server_ip"),
        Some(srv_pub)
    );

    // Verify creation-time tags & user-data key injection on every created instance:
    {
        let st = provider.api().state.lock().unwrap();
        assert_eq!(st.created.len(), 3);
        for req in &st.created {
            validate_creation_tags(&req.tags).unwrap();
            assert!(req.user_data.contains("ssh_host_ed25519_key"));
            assert!(req.user_data.contains("PasswordAuthentication no"));
            assert!(
                req.user_data
                    .contains(provider.ssh_keys().client_public_key())
            );
        }
        // Server firewall: SSH 22 strictly to runner `/32`; UDP 4433, TCP 50051, TCP 8080 strictly to client CIDRs!
        let srv_rules = st
            .port_rules
            .get(&("us-east-1".to_owned(), nodes.server.id.clone()))
            .unwrap();
        let ssh_rule = srv_rules.iter().find(|r| r.from_port == 22).unwrap();
        assert_eq!(ssh_rule.cidrs, vec!["203.0.113.77/32".to_owned()]);
        assert!(
            srv_rules
                .iter()
                .any(|r| r.from_port == 4433 && r.protocol == AppPortProtocol::Udp)
        );
        assert!(
            srv_rules
                .iter()
                .any(|r| r.from_port == 50051 && r.protocol == AppPortProtocol::Tcp)
        );
        assert!(
            srv_rules
                .iter()
                .any(|r| r.from_port == 8080 && r.protocol == AppPortProtocol::Tcp)
        );
        for app_rule in srv_rules.iter().filter(|r| r.from_port != 22) {
            assert!(!app_rule.cidrs.contains(&"203.0.113.77/32".to_owned()));
            assert!(app_rule.cidrs.iter().all(|c| c.ends_with("/32")));
            assert!(app_rule.ipv6_cidrs.iter().all(|c| c.ends_with("/128")));
        }
        // Client firewall: ONLY SSH 22 to runner `/32`!
        for c in &nodes.clients {
            let c_reg = c.metadata.get("region").unwrap().clone();
            let c_rules = st.port_rules.get(&(c_reg, c.id.clone())).unwrap();
            assert_eq!(c_rules.len(), 1);
            assert_eq!(c_rules[0].from_port, 22);
            assert_eq!(c_rules[0].cidrs, vec!["203.0.113.77/32".to_owned()]);
        }
    }

    // Verify known_hosts pinned to server + client IPs:
    let known = fs::read_to_string(provider.ssh_keys().known_hosts_path()).unwrap();
    assert!(known.contains(&format!(
        "{srv_pub} {}",
        provider.ssh_keys().host_public_key()
    )));

    // Verify fingerprint over strict-host-key SSH:
    let fp = provider.fingerprint(&nodes.server).unwrap();
    assert_eq!(fp.arch, "x86_64");
    assert_eq!(fp.cpus, 2);
    assert_eq!(fp.cpu_vendor.as_deref(), Some("GenuineIntel"));
    assert_eq!(fp.kernel, Some(Version::new(6, 8, 0)));
    assert_eq!(fp.numa_nodes, Some(1));

    // Verify `push_and_extract_bin_tar` and `push(executable: true)` execute with StrictHostKeyChecking=yes:
    assert_eq!(provider.name(), "lightsail");
    let tmp_dir = temp_dir("bin-tar");
    let tmp_tar = tmp_dir.join("bin.tar");
    fs::write(&tmp_tar, b"fake-tar").unwrap();
    provider
        .push_and_extract_bin_tar(&nodes.server, &tmp_tar, "/tmp/tokio-tune")
        .unwrap();
    let tmp_bin = tmp_dir.join("ref-server");
    fs::write(&tmp_bin, b"#!/bin/sh\n").unwrap();
    provider
        .push(
            &nodes.server,
            &[FileTransfer {
                local_path: tmp_bin,
                remote_path: PathBuf::from("/tmp/tokio-tune/ref-server"),
                executable: true,
            }],
        )
        .unwrap();
    {
        let calls = provider.runner().calls.lock().unwrap();
        assert!(!calls.is_empty());
        let expected_key = provider
            .ssh_keys()
            .client_private_key_path()
            .display()
            .to_string();
        let expected_kh = format!(
            "UserKnownHostsFile={}",
            provider.ssh_keys().known_hosts_path().display()
        );
        for call in calls.iter() {
            assert!(
                matches!(call.program.as_str(), "ssh" | "scp"),
                "unexpected runner program: {}",
                call.program
            );
            assert!(
                call.args.contains(&"StrictHostKeyChecking=yes".to_owned()),
                "missing StrictHostKeyChecking=yes in {:?}",
                call.args
            );
            assert!(
                call.args.contains(&expected_kh),
                "missing ephemeral UserKnownHostsFile in {:?}",
                call.args
            );
            assert!(
                call.args.contains(&"IdentitiesOnly=yes".to_owned()),
                "missing IdentitiesOnly=yes in {:?}",
                call.args
            );
            assert!(
                call.args.contains(&"BatchMode=yes".to_owned()),
                "missing BatchMode=yes in {:?}",
                call.args
            );
            assert!(
                call.args.contains(&expected_key),
                "missing ephemeral -i key path in {:?}",
                call.args
            );
        }
        assert!(
            calls.iter().any(|c| {
                c.program == "ssh"
                    && c.args
                        .iter()
                        .any(|a| a.contains("chmod 0755 /tmp/tokio-tune/ref-server"))
            }),
            "expected chmod 0755 for executable push"
        );
    }
    let _ = fs::remove_dir_all(&tmp_dir);

    // Verify teardown permanently deletes ALL 3 instances (never stop!):
    provider.teardown("run-ok-1").unwrap();
    {
        let st = provider.api().state.lock().unwrap();
        assert!(st.instances.is_empty(), "all instances must be deleted");
        assert_eq!(st.deleted.len(), 3);
    }

    // Double-check `parse_remote_fingerprint` rejects missing ARCH cleanly:
    assert!(parse_remote_fingerprint("CPUS=4\n").is_err());
}

#[test]
fn error_path_provisioning_failures_always_delete_already_created_instances() {
    let harness = sample_two_topology_harness(40.0, 50.0);
    let runner_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));

    // Case A: CreateInstances fails on 3rd instance (after server + client 0 created):
    let api_a = MockLightsailApi::new(44.0, 24.0);
    api_a.state.lock().unwrap().fail_create_after = Some(2);
    let mut cfg_a =
        LightsailProviderConfig::from_harness(&harness, "use1-hub", runner_ip, None).unwrap();
    cfg_a.ready_poll_interval = Duration::ZERO;
    let prov_a =
        LightsailProvider::with_ssh_keys(api_a, RecordingRunner::new(), cfg_a, test_ssh_keys())
            .unwrap();
    let topo_a = TopologySpec::new("err-create", vec![0], vec![1], harness.scenarios[0].clone());
    assert!(prov_a.provision(&topo_a).is_err());
    {
        let st = prov_a.api().state.lock().unwrap();
        assert_eq!(st.created.len(), 2);
        assert_eq!(
            st.deleted.len(),
            2,
            "both already-created instances must be deleted on error path"
        );
        assert!(st.instances.is_empty());
        // Verify reverse-order cleanup (client 0 deleted before hub server):
        assert_eq!(st.deleted[0].1, st.created[1].instance_name);
        assert_eq!(st.deleted[1].1, st.created[0].instance_name);
    }

    // Case B: PutInstancePublicPorts fails after ALL 3 instances are running:
    let api_b = MockLightsailApi::new(44.0, 24.0);
    api_b.state.lock().unwrap().fail_put_ports_on = Some("tt-err-ports-use1-hub-srv".to_owned());
    let mut cfg_b =
        LightsailProviderConfig::from_harness(&harness, "use1-hub", runner_ip, None).unwrap();
    cfg_b.ready_poll_interval = Duration::ZERO;
    let prov_b =
        LightsailProvider::with_ssh_keys(api_b, RecordingRunner::new(), cfg_b, test_ssh_keys())
            .unwrap();
    let topo_b = TopologySpec::new("err-ports", vec![0], vec![1], harness.scenarios[0].clone());
    assert!(prov_b.provision(&topo_b).is_err());
    {
        let st = prov_b.api().state.lock().unwrap();
        assert_eq!(st.created.len(), 3);
        assert_eq!(
            st.deleted.len(),
            3,
            "all 3 running instances must be deleted when PutInstancePublicPorts fails"
        );
        assert!(st.instances.is_empty());
    }
}

#[test]
fn aws_cli_lightsail_client_wire_argv_and_json_parsing() {
    let runner = RecordingRunner::new();
    runner.set_stdout(
        "lightsail get-regions",
        r#"{"regions":[{"name":"us-east-1"},{"name":"eu-west-1"}]}"#,
    );
    runner.set_stdout(
        "lightsail get-bundles",
        r#"{"bundles":[{"bundleId":"large_3_0","price":44.0,"cpuCount":2,"ramSizeInGb":8.0,"diskSizeInGb":160,"transferPerMonthInGb":5120,"isActive":true,"supportedPlatforms":["LINUX_UNIX"]}]}"#,
    );
    runner.set_stdout(
        "lightsail get-instance ",
        r#"{"instance":{"name":"tt-1-srv","bundleId":"large_3_0","blueprintId":"ubuntu_24_04","location":{"regionName":"us-east-1","availabilityZone":"us-east-1a"},"state":{"name":"running"},"publicIpAddress":"198.51.100.2","privateIpAddress":"10.0.0.2","ipv6Addresses":["2001:db8::2"],"createdAt":"2026-12-01T12:00:00Z","tags":[{"key":"tokio-tune","value":"true"}]}}"#,
    );
    runner.set_stdout(
        "lightsail get-instances",
        r#"{"instances":[{"name":"tt-1-srv","bundleId":"large_3_0","location":{"regionName":"us-east-1"},"state":{"name":"running"},"createdAt":1764590400,"tags":[{"key":"tokio-tune","value":"true"}]}]}"#,
    );
    runner.set_stdout(
        "lightsail get-instance-metric-data",
        r#"{"metricData":[{"timestamp":"2026-12-01T12:05:00Z","minimum":92.0,"average":95.5,"maximum":100.0}]}"#,
    );
    runner.set_stdout(
        "sts get-caller-identity",
        r#"{"UserId":"AROA123","Account":"123456789012","Arn":"arn:aws:sts::123456789012:assumed-role/r/s"}"#,
    );

    let client = AwsCliLightsailClient::with_runner(runner);
    assert_eq!(
        client.get_regions().unwrap(),
        vec!["us-east-1", "eu-west-1"]
    );
    let bundles = client.get_bundles("us-east-1").unwrap();
    assert_eq!(bundles.len(), 1);
    assert_eq!(bundles[0].price_usd_monthly, 44.0);

    let tags = build_creation_tags("run-wire", "use1-hub", 1_800_000_000).unwrap();
    client
        .create_instance(&CreateInstanceRequest {
            region: "us-east-1".to_owned(),
            availability_zone: "us-east-1a".to_owned(),
            instance_name: "tt-1-srv".to_owned(),
            blueprint_id: "ubuntu_24_04".to_owned(),
            bundle_id: "large_3_0".to_owned(),
            ip_address_type: "dualstack".to_owned(),
            user_data: "#!/bin/sh\necho ok\n".to_owned(),
            tags,
        })
        .unwrap();

    let inst = client.get_instance("us-east-1", "tt-1-srv").unwrap();
    assert_eq!(inst.state, "running");
    assert_eq!(inst.public_ip.as_deref(), Some("198.51.100.2"));
    assert!(inst.created_at_unix_secs.unwrap() > 1_700_000_000);

    let all = client.get_instances("us-east-1").unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].created_at_unix_secs, Some(1_764_590_400));

    let ports = build_scoped_port_rules(
        NodeRole::Client,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        &[],
        &[],
    )
    .unwrap();
    client
        .put_instance_public_ports("us-east-1", "tt-1-srv", &ports)
        .unwrap();

    let metrics = client
        .get_instance_metric_data("us-east-1", "tt-1-srv", "BurstCapacityPercentage", 60, 300)
        .unwrap();
    assert_eq!(metrics.len(), 1);
    assert_eq!(metrics[0].minimum, Some(92.0));

    client.delete_instance("us-east-1", "tt-1-srv").unwrap();
    assert_eq!(client.get_caller_identity().unwrap(), "123456789012");

    // Verify timestamp parser supports both numeric and RFC 3339 offsets:
    assert_eq!(
        parse_aws_timestamp_secs(&serde_json::json!("2026-12-01T12:00:00+00:00")),
        parse_aws_timestamp_secs(&serde_json::json!("2026-12-01T12:00:00Z"))
    );
}

#[test]
fn docs_aws_oidc_iam_and_budgets_templates_satisfy_section_10_5_least_privilege() {
    let aws_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/aws");
    assert!(aws_dir.join("README.md").exists());

    let read_json = |name: &str| -> serde_json::Value {
        let raw = fs::read_to_string(aws_dir.join(name))
            .unwrap_or_else(|e| panic!("failed to read docs/aws/{name}: {e}"));
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in docs/aws/{name}: {e}"))
    };

    // 1. Runner OIDC trust policy MUST pin `sub` strictly to `environment:aws-lightsail`
    //    (never `pull_request` or wildcard branch!).
    let runner_trust = read_json("oidc-trust-policy-runner.json");
    let runner_sub = runner_trust["Statement"][0]["Condition"]["StringEquals"]
        ["token.actions.githubusercontent.com:sub"]
        .as_str()
        .unwrap();
    assert!(runner_sub.ends_with(":environment:aws-lightsail"));
    assert!(!runner_sub.contains('*'));

    // 2. Plan & janitor OIDC trust policies pin strictly to default branch ref:
    for file in [
        "oidc-trust-policy-plan.json",
        "oidc-trust-policy-janitor.json",
    ] {
        let trust = read_json(file);
        let sub = trust["Statement"][0]["Condition"]["StringEquals"]
            ["token.actions.githubusercontent.com:sub"]
            .as_str()
            .unwrap();
        assert!(
            sub.contains(":ref:refs/heads/"),
            "{file} must pin default branch"
        );
        assert!(!sub.contains('*'));
    }

    // 3. Plan IAM policy is strictly read-only pricing (no Create/Delete/Put/Tag):
    let plan_iam = read_json("iam-policy-plan.json");
    let plan_actions: Vec<&str> = plan_iam["Statement"][0]["Action"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(plan_actions.contains(&"lightsail:GetBundles"));
    assert!(plan_actions.iter().all(|a| a.starts_with("lightsail:Get")));

    // 4. Runner IAM policy enforces §10.5 CreateOnlyTagged, TagOnlyOwned, MutateOnlyTagged,
    //    and NEVER grants UntagResource or StopInstance:
    let runner_iam = read_json("iam-policy-runner.json");
    let runner_raw = runner_iam.to_string();
    assert!(!runner_raw.contains("UntagResource"));
    assert!(!runner_raw.contains("StopInstance"));
    let stmts = runner_iam["Statement"].as_array().unwrap();
    let create_stmt = stmts
        .iter()
        .find(|s| s["Sid"] == "CreateOnlyTagged")
        .unwrap();
    assert_eq!(
        create_stmt["Condition"]["StringEquals"]["aws:RequestTag/tokio-tune"],
        "true"
    );
    let tag_stmt = stmts.iter().find(|s| s["Sid"] == "TagOnlyOwned").unwrap();
    assert_eq!(
        tag_stmt["Condition"]["StringEquals"]["aws:ResourceTag/tokio-tune"],
        "true"
    );
    let mutate_stmt = stmts
        .iter()
        .find(|s| s["Sid"] == "MutateOnlyTagged")
        .unwrap();
    assert_eq!(
        mutate_stmt["Condition"]["StringEquals"]["aws:ResourceTag/tokio-tune"],
        "true"
    );

    // 5. Shared janitor IAM policy is delete-only with `aws:ResourceTag/tokio-tune=true`:
    let jan_shared = read_json("iam-policy-janitor-shared.json");
    let jan_raw = jan_shared.to_string();
    assert!(!jan_raw.contains("CreateInstances"));
    assert!(!jan_raw.contains("TagResource"));
    let jan_del = jan_shared["Statement"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["Sid"] == "JanitorDeleteOnlyTagged")
        .unwrap();
    assert_eq!(
        jan_del["Condition"]["StringEquals"]["aws:ResourceTag/tokio-tune"],
        "true"
    );

    // 6. Dedicated janitor IAM policy is delete-only + STS GetCallerIdentity (no CreateInstances):
    let jan_ded = read_json("iam-policy-janitor-dedicated.json");
    assert!(!jan_ded.to_string().contains("CreateInstances"));
    assert!(jan_ded.to_string().contains("sts:GetCallerIdentity"));

    // 7. Delayed monthly Budgets deny-action denies `lightsail:CreateInstances`:
    let budgets = read_json("budgets-monthly-deny-action.json");
    assert_eq!(budgets["Statement"][0]["Effect"], "Deny");
    assert_eq!(
        budgets["Statement"][0]["Action"][0],
        "lightsail:CreateInstances"
    );
}

struct StubKeygenRunner {
    fail_on_call: Option<usize>,
    calls: Mutex<usize>,
}

impl CommandRunner for StubKeygenRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        let mut count = self.calls.lock().unwrap();
        let idx = *count;
        *count += 1;
        if self.fail_on_call == Some(idx) {
            return Ok(ExecOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "simulated ssh-keygen failure".to_owned(),
            });
        }
        if req.program == "ssh-keygen"
            && let Some(pos) = req.args.iter().position(|a| a == "-f")
            && let Some(path_str) = req.args.get(pos + 1)
        {
            let priv_path = PathBuf::from(path_str);
            let pub_path = PathBuf::from(format!("{path_str}.pub"));
            fs::write(
                &priv_path,
                "-----BEGIN OPENSSH PRIVATE KEY-----\nGEN_PRIV\n-----END OPENSSH PRIVATE KEY-----\n",
            )
            .unwrap();
            fs::write(
                &pub_path,
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGENPUBKEY tokio-tune-gen\n",
            )
            .unwrap();
        }
        Ok(ExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

struct FailingRunner {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

impl CommandRunner for FailingRunner {
    fn run(&self, _req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        Ok(ExecOutput {
            exit_code: self.exit_code,
            stdout: self.stdout.clone(),
            stderr: self.stderr.clone(),
        })
    }
}

#[derive(Default)]
struct StateApi {
    state: String,
    has_ip: bool,
    fail_delete: bool,
    tagged_instances: Vec<LightsailInstanceInfo>,
}

impl LightsailApi for StateApi {
    fn get_bundles(&self, _region: &str) -> Result<Vec<LightsailBundle>, ProviderError> {
        Ok(live_bundles(20.0, 10.0))
    }
    fn get_regions(&self) -> Result<Vec<String>, ProviderError> {
        Ok(vec!["us-east-1".to_owned(), "eu-west-1".to_owned()])
    }
    fn create_instance(&self, _req: &CreateInstanceRequest) -> Result<(), ProviderError> {
        Ok(())
    }
    fn get_instance(
        &self,
        region: &str,
        name: &str,
    ) -> Result<LightsailInstanceInfo, ProviderError> {
        Ok(LightsailInstanceInfo {
            name: name.to_owned(),
            region: region.to_owned(),
            availability_zone: Some(format!("{region}a")),
            bundle_id: "large_3_0".to_owned(),
            blueprint_id: "ubuntu_24_04".to_owned(),
            state: self.state.clone(),
            public_ip: self.has_ip.then(|| "198.51.100.5".to_owned()),
            private_ip: self.has_ip.then(|| "10.0.0.5".to_owned()),
            ipv6_addresses: Vec::new(),
            created_at_unix_secs: Some(1_700_000_000),
            tags: BTreeMap::new(),
        })
    }
    fn get_instances(&self, _region: &str) -> Result<Vec<LightsailInstanceInfo>, ProviderError> {
        Ok(self.tagged_instances.clone())
    }
    fn put_instance_public_ports(
        &self,
        _region: &str,
        _name: &str,
        _ports: &[LightsailPortRule],
    ) -> Result<(), ProviderError> {
        Ok(())
    }
    fn delete_instance(&self, _region: &str, name: &str) -> Result<(), ProviderError> {
        if self.fail_delete {
            Err(ProviderError::Telemetry {
                reason: format!("simulated delete failure on `{name}`"),
            })
        } else {
            Ok(())
        }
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
        Ok("123456789012".to_owned())
    }
}

#[test]
fn lightsail_edge_cases_keygen_ipv6_bundle_validation_posix_quoting_and_errors() {
    // 1. EphemeralSshKeys::generate success + Drop cleanup + ssh-keygen failure + invalid key material:
    let gen_runner = StubKeygenRunner {
        fail_on_call: None,
        calls: Mutex::new(0),
    };
    let generated_dir = {
        let keys = EphemeralSshKeys::generate(&gen_runner).unwrap();
        let priv_path = keys.client_private_key_path().to_path_buf();
        assert!(priv_path.exists());
        assert!(keys.client_public_key().starts_with("ssh-ed25519"));
        assert!(keys.host_public_key().starts_with("ssh-ed25519"));
        keys.add_known_host("2001:db8::42").unwrap();
        // Idempotent second add_known_host:
        keys.add_known_host("2001:db8::42").unwrap();
        assert!(keys.add_known_host("not-an-ip").is_err());
        priv_path.parent().unwrap().to_path_buf()
    };
    assert!(
        !generated_dir.exists(),
        "ephemeral SSH temp dir must be cleaned up on Drop"
    );

    let fail_keygen = StubKeygenRunner {
        fail_on_call: Some(1),
        calls: Mutex::new(0),
    };
    assert!(matches!(
        EphemeralSshKeys::generate(&fail_keygen),
        Err(ProviderError::CommandFailed { .. })
    ));
    assert!(EphemeralSshKeys::from_pem_material("", "pub", "hp", "hpub").is_err());
    assert!(
        EphemeralSshKeys::from_pem_material(
            "priv",
            "pub TOKIO_TUNE_INJECT",
            "host_priv",
            "host_pub"
        )
        .is_err()
    );

    // 2. LightsailBundle::validate & LightsailPlanOptions::validate error paths + unknown region:
    let mut bad_bundle = live_bundles(20.0, 10.0).remove(0);
    bad_bundle.bundle_id = " ".to_owned();
    assert!(bad_bundle.validate().is_err());
    bad_bundle.bundle_id = "large_3_0".to_owned();
    bad_bundle.is_active = false;
    assert!(bad_bundle.validate().is_err());
    bad_bundle.is_active = true;
    bad_bundle.price_usd_monthly = 0.0;
    assert!(bad_bundle.validate().is_err());
    bad_bundle.price_usd_monthly = f64::NAN;
    assert!(bad_bundle.validate().is_err());
    bad_bundle.price_usd_monthly = 20.0;
    bad_bundle.supported_platforms = vec!["WINDOWS".to_owned()];
    assert!(bad_bundle.validate().is_err());

    let mut bad_opts = LightsailPlanOptions {
        run_duration: Duration::ZERO,
        ..LightsailPlanOptions::default()
    };
    assert!(bad_opts.validate().is_err());
    bad_opts.run_duration = Duration::from_secs(60);
    bad_opts.janitor_sweep_interval = Duration::from_secs(600);
    assert!(bad_opts.validate().is_err());
    bad_opts.janitor_sweep_interval = Duration::from_secs(3600);
    bad_opts.egress_overage_usd_per_gb = -0.1;
    assert!(bad_opts.validate().is_err());

    // Unknown region rejected when verify_regions == true:
    let harness = sample_two_topology_harness(50.0, 50.0);
    let mut ls_unknown = harness.lightsail.clone().unwrap();
    ls_unknown.topologies[0].server.region = "aq-south-1".to_owned();
    let api_mock = MockLightsailApi::new(20.0, 10.0);
    assert!(
        build_lightsail_plan(&api_mock, &ls_unknown, &LightsailPlanOptions::default()).is_err()
    );

    // Creation tag error branches:
    assert!(build_creation_tags("run-1", "topo-1", 0).is_err());
    let mut dup_tags = build_creation_tags("run-1", "topo-1", 1_800_000_000).unwrap();
    dup_tags.push(dup_tags[0].clone());
    assert!(validate_creation_tags(&dup_tags).is_err());
    let mut bad_val_tags = build_creation_tags("run-1", "topo-1", 1_800_000_000).unwrap();
    bad_val_tags[1].value = "bad,val=1".to_owned();
    assert!(validate_creation_tags(&bad_val_tags).is_err());

    // 3. IPv6 runner & client strict `/128` rules + port validation errors + derive_app_ports_from_harness:
    let v6_runner = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
    let v6_client = IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap());
    let v6_rules = build_scoped_port_rules(
        NodeRole::Server,
        v6_runner,
        &[v6_client],
        &default_app_ports(),
    )
    .unwrap();
    assert_eq!(v6_rules[0].ipv6_cidrs, vec!["2001:db8::1/128".to_owned()]);
    assert!(v6_rules[0].cidrs.is_empty());
    assert_eq!(v6_rules[1].ipv6_cidrs, vec!["2001:db8::2/128".to_owned()]);

    assert!(
        build_scoped_port_rules(NodeRole::Server, v6_runner, &[], &default_app_ports()).is_err()
    );
    assert!(
        LightsailPortRule {
            from_port: 0,
            to_port: 80,
            protocol: AppPortProtocol::Tcp,
            cidrs: vec!["203.0.113.1/32".to_owned()],
            ipv6_cidrs: Vec::new(),
        }
        .validate()
        .is_err()
    );
    assert!(
        LightsailPortRule {
            from_port: 80,
            to_port: 80,
            protocol: AppPortProtocol::Tcp,
            cidrs: Vec::new(),
            ipv6_cidrs: Vec::new(),
        }
        .validate()
        .is_err()
    );
    for bad_v4 in ["203.0.113.1", "not-an-ip/32", "0.0.0.0/32"] {
        assert!(
            LightsailPortRule {
                from_port: 80,
                to_port: 80,
                protocol: AppPortProtocol::Tcp,
                cidrs: vec![bad_v4.to_owned()],
                ipv6_cidrs: Vec::new(),
            }
            .validate()
            .is_err()
        );
    }
    for bad_v6 in ["2001:db8::1", "2001:db8::/64", "not-v6/128", "::/128"] {
        assert!(
            LightsailPortRule {
                from_port: 80,
                to_port: 80,
                protocol: AppPortProtocol::Tcp,
                cidrs: Vec::new(),
                ipv6_cidrs: vec![bad_v6.to_owned()],
            }
            .validate()
            .is_err()
        );
    }
    let derived = derive_app_ports_from_harness(&harness);
    assert_eq!(derived.len(), 3);

    // 4. `build_posix_remote_command` with cwd, env, cpus, and single-quote escaping:
    let mut env_map = BTreeMap::new();
    env_map.insert("TOKIO_TUNE_MODE".to_owned(), "a'b c".to_owned());
    let mut complex_req = ExecRequest::new("/usr/bin/my prog")
        .args(["--flag", "hello world", "it's"])
        .cwd(PathBuf::from("/tmp/my dir"))
        .cpus(vec![0, 2]);
    complex_req.env = env_map;
    let posix = build_posix_remote_command(&complex_req);
    assert!(posix.contains("cd '/tmp/my dir' &&"));
    assert!(posix.contains("env 'TOKIO_TUNE_MODE=a'\"'\"'b c'"));
    assert!(posix.contains("taskset -c 0,2"));
    assert!(posix.contains("'/usr/bin/my prog' --flag 'hello world' 'it'\"'\"'s'"));

    // 5. `StaticBundleCatalogApi` per-region format + unsupported methods + `allocation_for`:
    let dir = temp_dir("static-catalog");
    let per_reg_path = dir.join("per-region.json");
    fs::write(
        &per_reg_path,
        serde_json::json!({
            "regions": {
                "us-east-1": { "bundles": [{ "bundleId": "large_3_0", "price": 44.0, "isActive": true }] },
                "eu-west-1": { "bundles": [{ "bundleId": "medium_3_0", "price": 24.0, "isActive": true }] }
            }
        })
        .to_string(),
    )
    .unwrap();
    let static_api = StaticBundleCatalogApi::from_json_file(&per_reg_path, &[]).unwrap();
    assert_eq!(static_api.get_regions().unwrap().len(), 2);
    assert_eq!(static_api.get_bundles("us-east-1").unwrap().len(), 1);
    assert!(static_api.get_bundles("ap-south-1").is_err());
    let dummy_req = CreateInstanceRequest {
        region: "us-east-1".to_owned(),
        availability_zone: "us-east-1a".to_owned(),
        instance_name: "tt-x".to_owned(),
        blueprint_id: "ubuntu_24_04".to_owned(),
        bundle_id: "large_3_0".to_owned(),
        ip_address_type: "ipv4".to_owned(),
        user_data: String::new(),
        tags: build_creation_tags("r", "t", 1_800_000_000).unwrap(),
    };
    assert!(matches!(
        static_api.create_instance(&dummy_req),
        Err(ProviderError::Unsupported { .. })
    ));
    assert!(matches!(
        static_api.get_instance("us-east-1", "tt-x"),
        Err(ProviderError::Unsupported { .. })
    ));
    assert!(matches!(
        static_api.get_instances("us-east-1"),
        Err(ProviderError::Unsupported { .. })
    ));
    assert!(matches!(
        static_api.put_instance_public_ports("us-east-1", "tt-x", &v6_rules),
        Err(ProviderError::Unsupported { .. })
    ));
    assert!(matches!(
        static_api.delete_instance("us-east-1", "tt-x"),
        Err(ProviderError::Unsupported { .. })
    ));
    assert!(matches!(
        static_api.get_instance_metric_data("us-east-1", "tt-x", "CPU", 60, 300),
        Err(ProviderError::Unsupported { .. })
    ));
    assert!(matches!(
        static_api.get_caller_identity(),
        Err(ProviderError::Unsupported { .. })
    ));
    let plan = build_lightsail_plan(
        &api_mock,
        harness.lightsail.as_ref().unwrap(),
        &LightsailPlanOptions::default(),
    )
    .unwrap();
    assert!(plan.allocation_for("use1-hub").is_some());
    assert!(plan.allocation_for("nonexistent").is_none());
    let _ = fs::remove_dir_all(&dir);

    // 6. `AwsCliLightsailClient` error exits, invalid JSON, bad account ID, timestamps, fingerprint units:
    let cli_fail = AwsCliLightsailClient::with_runner(FailingRunner {
        exit_code: 254,
        stdout: String::new(),
        stderr: "AccessDenied".to_owned(),
    })
    .with_aws_bin("/usr/local/bin/aws");
    assert!(matches!(
        cli_fail.get_regions(),
        Err(ProviderError::CommandFailed { exit_code: 254, .. })
    ));
    let cli_bad_json = AwsCliLightsailClient::with_runner(FailingRunner {
        exit_code: 0,
        stdout: "{not-json".to_owned(),
        stderr: String::new(),
    });
    assert!(matches!(
        cli_bad_json.get_regions(),
        Err(ProviderError::Telemetry { .. })
    ));
    let cli_bad_acct = AwsCliLightsailClient::with_runner(FailingRunner {
        exit_code: 0,
        stdout: r#"{"Account":"short"}"#.to_owned(),
        stderr: String::new(),
    });
    assert!(matches!(
        cli_bad_acct.get_caller_identity(),
        Err(ProviderError::Telemetry { .. })
    ));
    assert!(
        cli_bad_acct
            .put_instance_public_ports("us-east-1", "tt-1", &[])
            .is_err()
    );
    assert!(parse_aws_bundles_json(&serde_json::json!({})).is_err());
    assert!(parse_aws_regions_json(&serde_json::json!({})).is_err());
    assert_eq!(
        parse_aws_timestamp_secs(&serde_json::json!(1_700_000_000.9)),
        Some(1_700_000_000)
    );
    assert_eq!(
        parse_aws_timestamp_secs(&serde_json::json!("1700000000")),
        Some(1_700_000_000)
    );
    let ts_utc = parse_aws_timestamp_secs(&serde_json::json!("2026-02-15T10:00:00Z")).unwrap();
    let ts_minus =
        parse_aws_timestamp_secs(&serde_json::json!("2026-02-15T05:00:00-05:00")).unwrap();
    assert_eq!(ts_utc, ts_minus);
    assert!(parse_aws_timestamp_secs(&serde_json::json!("2026-99-99T00:00:00Z")).is_none());

    let fp_mb = parse_remote_fingerprint("ARCH=aarch64\nCPUS=4\nL3=16M\n").unwrap();
    assert_eq!(fp_mb.l3_cache.unwrap().as_bytes(), 16 * 1024 * 1024);
    let fp_bytes = parse_remote_fingerprint("ARCH=x86_64\nCPUS=2\nL3=4096\n").unwrap();
    assert_eq!(fp_bytes.l3_cache.unwrap().as_bytes(), 4096);
    assert!(parse_remote_fingerprint("ARCH=x86_64\nCPUS=0\n").is_err());

    // 7. `LightsailProvider::wait_instance_running` terminal-state & timeout + teardown error aggregation + IPv6 scp bracketing:
    let runner_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let mut cfg_term =
        LightsailProviderConfig::from_harness(&harness, "use1-hub", runner_ip, None).unwrap();
    cfg_term.ready_max_polls = 2;
    cfg_term.ready_poll_interval = Duration::ZERO;
    let prov_term = LightsailProvider::with_ssh_keys(
        StateApi {
            state: "error".to_owned(),
            has_ip: false,
            fail_delete: true,
            tagged_instances: Vec::new(),
        },
        RecordingRunner::new(),
        cfg_term.clone(),
        test_ssh_keys(),
    )
    .unwrap();
    let topo_spec = TopologySpec::new("term-1", vec![0], vec![1], harness.scenarios[0].clone());
    let term_err = prov_term.provision(&topo_spec).unwrap_err();
    assert!(term_err.to_string().contains("cleanup"));

    let prov_timeout = LightsailProvider::with_ssh_keys(
        StateApi {
            state: "pending".to_owned(),
            has_ip: false,
            fail_delete: false,
            tagged_instances: Vec::new(),
        },
        RecordingRunner::new(),
        cfg_term.clone(),
        test_ssh_keys(),
    )
    .unwrap();
    assert!(matches!(
        prov_timeout.provision(&topo_spec),
        Err(ProviderError::Timeout { .. })
    ));

    // Teardown scans region tags and aggregates DeleteInstance errors:
    let mut orphan_tags = BTreeMap::new();
    orphan_tags.insert("tokio-tune".to_owned(), "true".to_owned());
    orphan_tags.insert("run_id".to_owned(), "orphan-run".to_owned());
    orphan_tags.insert("topology".to_owned(), "use1-hub".to_owned());
    let prov_teardown_err = LightsailProvider::with_ssh_keys(
        StateApi {
            state: "running".to_owned(),
            has_ip: true,
            fail_delete: true,
            tagged_instances: vec![LightsailInstanceInfo {
                name: "tt-orphan-srv".to_owned(),
                region: "us-east-1".to_owned(),
                availability_zone: None,
                bundle_id: "large_3_0".to_owned(),
                blueprint_id: "ubuntu_24_04".to_owned(),
                state: "running".to_owned(),
                public_ip: Some("198.51.100.9".to_owned()),
                private_ip: None,
                ipv6_addresses: Vec::new(),
                created_at_unix_secs: None,
                tags: orphan_tags,
            }],
        },
        RecordingRunner::new(),
        cfg_term.clone(),
        test_ssh_keys(),
    )
    .unwrap();
    assert!(matches!(
        prov_teardown_err.teardown("orphan-run"),
        Err(ProviderError::Telemetry { .. })
    ));

    // IPv6 scp target bracketing and push_and_extract_bin_tar path validation:
    let mut v6_meta = BTreeMap::new();
    v6_meta.insert("ssh_ip".to_owned(), "2001:db8::99".to_owned());
    let v6_node = NodeHandle {
        id: "v6-node".to_owned(),
        role: NodeRole::Server,
        address: "2001:db8::99".to_owned(),
        namespace: None,
        interface: None,
        allowed_cpus: vec![0],
        metadata: v6_meta,
    };
    assert!(
        prov_timeout
            .push_and_extract_bin_tar(&v6_node, Path::new("/tmp/a.tar"), "../escape")
            .is_err()
    );
    prov_timeout
        .push(
            &v6_node,
            &[FileTransfer {
                local_path: PathBuf::from("/tmp/a.bin"),
                remote_path: PathBuf::from("/tmp/b.bin"),
                executable: false,
            }],
        )
        .unwrap();
    let last_scp = prov_timeout
        .runner()
        .calls
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert!(
        last_scp
            .args
            .iter()
            .any(|a| a == "ubuntu@[2001:db8::99]:/tmp/b.bin"),
        "IPv6 scp destination must be bracketed: {:?}",
        last_scp.args
    );
}

#[test]
fn teardown_accumulates_regional_discovery_and_deletion_failures_after_restart() {
    let harness = sample_two_topology_harness(40.0, 50.0);
    let runner_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
    let mut cfg =
        LightsailProviderConfig::from_harness(&harness, "use1-hub", runner_ip, None).unwrap();
    cfg.ready_poll_interval = Duration::ZERO;

    // Fresh provider with empty in-memory `tracked` state (simulating process restart):
    // regional `GetInstances` is the sole source of instance names!
    let api = MockLightsailApi::new(44.0, 24.0);
    {
        let mut st = api.state.lock().unwrap();
        let mut tags = BTreeMap::new();
        tags.insert("tokio-tune".to_owned(), "true".to_owned());
        tags.insert("run_id".to_owned(), "restart-run".to_owned());
        tags.insert("topology".to_owned(), "use1-hub".to_owned());
        for (region, name) in [
            ("us-east-1", "tt-restart-srv"),
            ("us-east-1", "tt-restart-cli0"),
            ("eu-west-1", "tt-restart-cli1"),
        ] {
            st.instances.insert(
                (region.to_owned(), name.to_owned()),
                LightsailInstanceInfo {
                    name: name.to_owned(),
                    region: region.to_owned(),
                    availability_zone: Some(format!("{region}a")),
                    bundle_id: "medium_3_0".to_owned(),
                    blueprint_id: "ubuntu_24_04".to_owned(),
                    state: "running".to_owned(),
                    public_ip: Some("198.51.100.20".to_owned()),
                    private_ip: Some("10.10.0.20".to_owned()),
                    ipv6_addresses: Vec::new(),
                    created_at_unix_secs: Some(1_700_000_000),
                    tags: tags.clone(),
                },
            );
        }
        // Fail discovery in `eu-west-1` while keeping `us-east-1` reachable, AND
        // also fail deletion of `tt-restart-cli0` in `us-east-1`.
        st.fail_get_instances_regions.insert("eu-west-1".to_owned());
        st.fail_delete_on.insert("tt-restart-cli0".to_owned());
    }

    let prov = LightsailProvider::with_ssh_keys(api, RecordingRunner::new(), cfg, test_ssh_keys())
        .unwrap();
    let err = prov.teardown("restart-run").expect_err(
        "teardown must fail when a region cannot be discovered or an instance fails deletion",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("eu-west-1") && msg.contains("retry required"),
        "error must identify unreachable region `eu-west-1` for retry, got: {msg}"
    );
    assert!(
        msg.contains("us-east-1/tt-restart-cli0"),
        "error must also include DeleteInstance failure in reachable region, got: {msg}"
    );

    // Reachable `us-east-1/tt-restart-srv` MUST still have been deleted!
    {
        let st = prov.api().state.lock().unwrap();
        assert_eq!(
            st.deleted,
            vec![("us-east-1".to_owned(), "tt-restart-srv".to_owned())],
            "cleanup must still delete reachable instances in non-failing regions"
        );
    }

    // Once transient faults clear, retrying teardown cleans up the remaining instances cleanly!
    {
        let mut st = prov.api().state.lock().unwrap();
        st.fail_get_instances_regions.clear();
        st.fail_delete_on.clear();
    }
    prov.teardown("restart-run").unwrap();
    assert!(prov.api().state.lock().unwrap().instances.is_empty());
}
