//! Phase 6 / P6.1 contract & static security tests:
//! - `SelfHostedProvider` lifecycle, strict SSH/SCP host-key verification, custom SSH port,
//!   IPv6 scp bracketing, partial-provision rollback, teardown cleanup, and config validation
//! - `Ec2Provider` & `AwsCliEc2Client` lifecycle, preflight budget abort before `RunInstances`,
//!   creation-time tags, ephemeral SSH key injection, mid-provision `TerminateInstances` cleanup,
//!   wire argv/JSON parsing, and terminal-state/timeout handling
//! - Static workflow check (`scripts/ci/check-prod-confirm-workflow.sh`) confirming zero
//!   `pull_request` triggers on `.github/workflows/tokio-tune-prod-confirm.yml`, zero
//!   `self-hosted` labels on `.github/workflows/tokio-tune.yml`, and negative mutation rejections.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cargo_tokio_tune::harness_config::ScenarioConfig;
use cargo_tokio_tune::lightsail::EphemeralSshKeys;
use cargo_tokio_tune::prod_providers::{
    AwsCliEc2Client, Ec2Api, Ec2InstanceInfo, Ec2Provider, Ec2ProviderConfig,
    Ec2RunInstanceRequest, SelfHostedHostSpec, SelfHostedProvider, SelfHostedProviderConfig,
    parse_ec2_instances_json, parse_ec2_run_instance_id,
};
use cargo_tokio_tune::provider::{
    CommandRunner, ExecOutput, ExecRequest, FileTransfer, Provider, ProviderError, TopologySpec,
};
use semver::Version;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tt-p61-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct RecordingRunner {
    calls: Mutex<Vec<ExecRequest>>,
    stdout_map: Mutex<BTreeMap<String, String>>,
    fail_on_contains: Mutex<Option<String>>,
}

impl RecordingRunner {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            stdout_map: Mutex::new(BTreeMap::new()),
            fail_on_contains: Mutex::new(None),
        }
    }

    fn set_stdout(&self, needle: &str, out: &str) {
        self.stdout_map
            .lock()
            .unwrap()
            .insert(needle.to_owned(), out.to_owned());
    }

    fn set_fail_on(&self, needle: &str) {
        *self.fail_on_contains.lock().unwrap() = Some(needle.to_owned());
    }
}

impl CommandRunner for RecordingRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecOutput, ProviderError> {
        self.calls.lock().unwrap().push(req.clone());
        let joined = format!("{} {}", req.program, req.args.join(" "));
        if let Some(ref fail_needle) = *self.fail_on_contains.lock().unwrap()
            && joined.contains(fail_needle.as_str())
        {
            return Ok(ExecOutput {
                exit_code: 255,
                stdout: String::new(),
                stderr: format!("simulated failure matching `{fail_needle}`"),
            });
        }
        let stdout = self
            .stdout_map
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| joined.contains(k.as_str()))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        Ok(ExecOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    }
}

fn sample_self_hosted_cfg() -> SelfHostedProviderConfig {
    SelfHostedProviderConfig {
        server: SelfHostedHostSpec {
            id: "prod-srv-0".to_owned(),
            ssh_host: IpAddr::V4(Ipv4Addr::new(10, 50, 0, 10)),
            data_ip: IpAddr::V4(Ipv4Addr::new(10, 60, 0, 10)),
            ssh_user: "tokio-tune".to_owned(),
            ssh_port: 2222,
            scenario: None,
            allowed_cpus: vec![0, 1, 2, 3, 4, 5, 6, 7],
        },
        clients: vec![
            SelfHostedHostSpec {
                id: "prod-cli-0".to_owned(),
                ssh_host: IpAddr::V4(Ipv4Addr::new(10, 50, 0, 11)),
                data_ip: IpAddr::V4(Ipv4Addr::new(10, 60, 0, 11)),
                ssh_user: "tokio-tune".to_owned(),
                ssh_port: 2222,
                scenario: Some("lan".to_owned()),
                allowed_cpus: vec![0, 1, 2, 3],
            },
            SelfHostedHostSpec {
                id: "prod-cli-v6".to_owned(),
                ssh_host: IpAddr::V6("2001:db8::12".parse::<Ipv6Addr>().unwrap()),
                data_ip: IpAddr::V6("2001:db8::12".parse::<Ipv6Addr>().unwrap()),
                ssh_user: "tokio-tune".to_owned(),
                ssh_port: 22,
                scenario: Some("cross_az".to_owned()),
                allowed_cpus: Vec::new(),
            },
        ],
        private_key_path: PathBuf::from("/etc/tokio-tune/id_ed25519"),
        known_hosts_path: PathBuf::from("/etc/tokio-tune/known_hosts"),
        remote_work_root: PathBuf::from("/tmp/tokio-tune-prod"),
    }
}

fn sample_topo(run_id: &str) -> TopologySpec {
    TopologySpec::new(
        run_id,
        vec![0, 1, 2, 3],
        vec![4, 5],
        ScenarioConfig {
            name: "lan".to_owned(),
            netem: Default::default(),
        },
    )
}

#[test]
fn self_hosted_provider_contract_strict_ssh_rollback_teardown_and_validation() {
    let runner = RecordingRunner::new();
    runner.set_stdout(
        "ARCH=$(uname -m)",
        "ARCH=x86_64\nCPUS=16\nKERNEL=6.8.0-45-generic\nVENDOR=AuthenticAMD\nMODEL=AMD EPYC 9R14\nNUMA=2\nL3=32M\n",
    );
    let cfg = sample_self_hosted_cfg();
    let provider = SelfHostedProvider::with_runner(runner, cfg.clone()).unwrap();
    assert_eq!(provider.name(), "self-hosted");
    assert_eq!(provider.config().server.id, "prod-srv-0");

    let topo = sample_topo("prod-run-1");
    let cost = provider
        .estimate_cost(&topo, Duration::from_secs(7200))
        .unwrap();
    assert_eq!(cost.estimated_usd, 0.0);

    let nodes = provider.provision(&topo).unwrap();
    assert_eq!(nodes.server.id, "prod-srv-0");
    assert_eq!(nodes.server.address, "10.60.0.10");
    assert_eq!(nodes.server.allowed_cpus, vec![0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(nodes.clients.len(), 2);
    assert_eq!(
        nodes.clients[0]
            .metadata
            .get("target_server_ip")
            .map(String::as_str),
        Some("10.60.0.10")
    );
    // Client 1 had empty allowed_cpus so inherits topology.client_cpus:
    assert_eq!(nodes.clients[1].allowed_cpus, vec![4, 5]);

    let fp = provider.fingerprint(&nodes.server).unwrap();
    assert_eq!(fp.arch, "x86_64");
    assert_eq!(fp.cpus, 16);
    assert_eq!(fp.cpu_vendor.as_deref(), Some("AuthenticAMD"));
    assert_eq!(fp.numa_nodes, Some(2));
    assert_eq!(fp.kernel, Some(Version::new(6, 8, 0)));

    // Push executable to IPv4 server (port 2222) and IPv6 client (bracketed scp):
    provider
        .push(
            &nodes.server,
            &[FileTransfer {
                local_path: PathBuf::from("/tmp/ref-server"),
                remote_path: PathBuf::from("/tmp/tokio-tune-prod/prod-run-1/ref-server"),
                executable: true,
            }],
        )
        .unwrap();
    provider
        .push(
            &nodes.clients[1],
            &[FileTransfer {
                local_path: PathBuf::from("/tmp/loadgen"),
                remote_path: PathBuf::from("/tmp/tokio-tune-prod/prod-run-1/loadgen"),
                executable: false,
            }],
        )
        .unwrap();

    // Teardown removes per-run directory on all 3 nodes:
    provider.teardown("prod-run-1").unwrap();

    {
        let calls = provider.runner().calls.lock().unwrap();
        for call in calls.iter() {
            assert!(matches!(call.program.as_str(), "ssh" | "scp"));
            assert!(call.args.contains(&"StrictHostKeyChecking=yes".to_owned()));
            assert!(
                call.args
                    .contains(&"UserKnownHostsFile=/etc/tokio-tune/known_hosts".to_owned())
            );
            assert!(call.args.contains(&"IdentitiesOnly=yes".to_owned()));
        }
        assert!(calls.iter().any(|c| {
            c.program == "scp"
                && c.args.iter().any(|a| {
                    a == "tokio-tune@[2001:db8::12]:/tmp/tokio-tune-prod/prod-run-1/loadgen"
                })
        }));
        assert!(calls.iter().any(|c| {
            c.program == "ssh"
                && c.args
                    .iter()
                    .any(|a| a.contains("rm -rf /tmp/tokio-tune-prod/prod-run-1"))
        }));
    }

    // Partial provision failure rolls back already-prepared nodes:
    let fail_runner = RecordingRunner::new();
    fail_runner.set_fail_on("2001:db8::12");
    let fail_prov = SelfHostedProvider::with_runner(fail_runner, cfg.clone()).unwrap();
    assert!(fail_prov.provision(&sample_topo("rollback-1")).is_err());
    {
        let calls = fail_prov.runner().calls.lock().unwrap();
        let rm_calls = calls
            .iter()
            .filter(|c| {
                c.args
                    .iter()
                    .any(|a| a.contains("rm -rf /tmp/tokio-tune-prod/rollback-1"))
            })
            .count();
        assert_eq!(
            rm_calls, 2,
            "must roll back server + client 0 on client 1 failure"
        );
    }

    // Validation errors:
    let mut bad_cfg = cfg.clone();
    bad_cfg.clients.clear();
    assert!(bad_cfg.validate().is_err());
    let mut dup_cfg = cfg.clone();
    dup_cfg.clients[0].id = dup_cfg.server.id.clone();
    assert!(dup_cfg.validate().is_err());
    let mut bad_port = cfg.clone();
    bad_port.server.ssh_port = 0;
    assert!(bad_port.validate().is_err());
    let mut bad_ip = cfg.clone();
    bad_ip.server.ssh_host = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    assert!(bad_ip.validate().is_err());
    let mut bad_kh = cfg.clone();
    bad_kh.known_hosts_path = PathBuf::new();
    assert!(bad_kh.validate().is_err());
    let mut bad_root = cfg;
    bad_root.remote_work_root = PathBuf::from("/tmp/../escape");
    assert!(bad_root.validate().is_err());
}

// ============================================================================
// Ec2Provider & AwsCliEc2Client tests
// ============================================================================

#[derive(Default)]
struct MockEc2State {
    launched: Vec<(String, Ec2RunInstanceRequest)>,
    instances: BTreeMap<String, Ec2InstanceInfo>,
    terminated: Vec<String>,
    fail_launch_after: Option<usize>,
    override_state: Option<String>,
    hourly_rates: BTreeMap<String, f64>,
}

struct MockEc2Api {
    state: Mutex<MockEc2State>,
}

impl MockEc2Api {
    fn new(srv_rate: f64, cli_rate: f64) -> Self {
        let mut rates = BTreeMap::new();
        rates.insert("c7i.4xlarge".to_owned(), srv_rate);
        rates.insert("c7i.2xlarge".to_owned(), cli_rate);
        Self {
            state: Mutex::new(MockEc2State {
                hourly_rates: rates,
                ..MockEc2State::default()
            }),
        }
    }
}

impl Ec2Api for MockEc2Api {
    fn run_instance(&self, req: &Ec2RunInstanceRequest) -> Result<String, ProviderError> {
        req.validate()?;
        let mut g = self.state.lock().unwrap();
        if let Some(lim) = g.fail_launch_after
            && g.launched.len() >= lim
        {
            return Err(ProviderError::Telemetry {
                reason: "simulated EC2 RunInstances capacity failure".to_owned(),
            });
        }
        let idx = g.launched.len() + 1;
        let id = format!("i-000000000000000{idx}");
        let st = g
            .override_state
            .clone()
            .unwrap_or_else(|| "running".to_owned());
        let info = Ec2InstanceInfo {
            instance_id: id.clone(),
            region: req.region.clone(),
            instance_type: req.instance_type.clone(),
            state: st,
            private_ip: Some(format!("10.20.0.{idx}")),
            public_ip: Some(format!("198.51.100.{idx}")),
            tags: req.tags.clone(),
        };
        g.instances.insert(id.clone(), info);
        g.launched.push((id.clone(), req.clone()));
        Ok(id)
    }

    fn describe_instance(
        &self,
        _region: &str,
        instance_id: &str,
    ) -> Result<Ec2InstanceInfo, ProviderError> {
        self.state
            .lock()
            .unwrap()
            .instances
            .get(instance_id)
            .cloned()
            .ok_or_else(|| ProviderError::Telemetry {
                reason: format!("EC2 instance `{instance_id}` not found"),
            })
    }

    fn describe_instances_by_run(
        &self,
        _region: &str,
        run_id: &str,
    ) -> Result<Vec<Ec2InstanceInfo>, ProviderError> {
        let g = self.state.lock().unwrap();
        Ok(g.instances
            .values()
            .filter(|i| i.tags.get("run_id").map(String::as_str) == Some(run_id))
            .cloned()
            .collect())
    }

    fn terminate_instances(
        &self,
        _region: &str,
        instance_ids: &[String],
    ) -> Result<(), ProviderError> {
        let mut g = self.state.lock().unwrap();
        for id in instance_ids {
            g.instances.remove(id);
            g.terminated.push(id.clone());
        }
        Ok(())
    }

    fn get_hourly_price_usd(
        &self,
        _region: &str,
        instance_type: &str,
    ) -> Result<f64, ProviderError> {
        self.state
            .lock()
            .unwrap()
            .hourly_rates
            .get(instance_type)
            .copied()
            .ok_or_else(|| ProviderError::InvalidInput {
                field: "ec2.pricing".to_owned(),
                reason: format!("unknown instance_type `{instance_type}`"),
            })
    }
}

fn test_ssh_keys() -> EphemeralSshKeys {
    EphemeralSshKeys::from_pem_material(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nEC2_CLI_PRIV\n-----END OPENSSH PRIVATE KEY-----",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEC2CLIPUB tokio-tune-ec2",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nEC2_HOST_PRIV\n-----END OPENSSH PRIVATE KEY-----",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEC2HOSTPUB tokio-tune-ec2-host",
    )
    .unwrap()
}

fn sample_ec2_cfg(budget_usd: f64) -> Ec2ProviderConfig {
    Ec2ProviderConfig {
        region: "us-east-1".to_owned(),
        ami_id: "ami-0123456789abcdef0".to_owned(),
        subnet_id: "subnet-0123456789abcdef0".to_owned(),
        security_group_ids: vec!["sg-0123456789abcdef0".to_owned()],
        server_instance_type: "c7i.4xlarge".to_owned(),
        client_instance_type: "c7i.2xlarge".to_owned(),
        client_count: 2,
        placement_group: Some("tokio-tune-cluster-pg".to_owned()),
        ssh_user: "ubuntu".to_owned(),
        use_private_ip_for_ssh: true,
        budget_usd,
        ttl: Duration::from_secs(4 * 3600),
        ready_max_polls: 2,
        ready_poll_interval: Duration::ZERO,
    }
}

#[test]
fn ec2_provider_lifecycle_budget_abort_error_termination_and_aws_cli_wire_parsing() {
    // 1. Preflight budget abort BEFORE any RunInstances call:
    //    1x $0.70/h + 2x $0.35/h = $1.40/h * 6h orphan window = $8.40 > $5.00 budget!
    let api_over = MockEc2Api::new(0.70, 0.35);
    let prov_over = Ec2Provider::with_ssh_keys(
        api_over,
        RecordingRunner::new(),
        sample_ec2_cfg(5.0),
        test_ssh_keys(),
    )
    .unwrap();
    let err = prov_over.provision(&sample_topo("ec2-over")).unwrap_err();
    assert!(err.to_string().contains("aborting before RunInstances"));
    assert!(prov_over.api().state.lock().unwrap().launched.is_empty());

    // 2. Full successful EC2 lifecycle:
    let api_ok = MockEc2Api::new(0.70, 0.35);
    let runner_ok = RecordingRunner::new();
    runner_ok.set_stdout(
        "ARCH=$(uname -m)",
        "ARCH=x86_64\nCPUS=16\nKERNEL=6.8.0-1018-aws\nVENDOR=GenuineIntel\nMODEL=Intel Xeon 8488C\nNUMA=1\nL3=32M\n",
    );
    let prov_ok =
        Ec2Provider::with_ssh_keys(api_ok, runner_ok, sample_ec2_cfg(20.0), test_ssh_keys())
            .unwrap();
    assert_eq!(prov_ok.name(), "ec2");
    let nodes = prov_ok.provision(&sample_topo("ec2-ok-1")).unwrap();
    assert_eq!(nodes.clients.len(), 2);
    assert_eq!(nodes.server.address, "10.20.0.1");
    assert_eq!(
        nodes.clients[0]
            .metadata
            .get("target_server_ip")
            .map(String::as_str),
        Some("10.20.0.1")
    );
    {
        let st = prov_ok.api().state.lock().unwrap();
        assert_eq!(st.launched.len(), 3);
        for (_, req) in &st.launched {
            assert_eq!(req.tags.get("tokio-tune").map(String::as_str), Some("true"));
            assert_eq!(
                req.placement_group.as_deref(),
                Some("tokio-tune-cluster-pg")
            );
            assert!(req.user_data.contains("ssh_host_ed25519_key"));
        }
    }

    let fp = prov_ok.fingerprint(&nodes.server).unwrap();
    assert_eq!(fp.cpus, 16);
    prov_ok
        .push(
            &nodes.server,
            &[FileTransfer {
                local_path: PathBuf::from("/tmp/bin.tar"),
                remote_path: PathBuf::from("/tmp/bin.tar"),
                executable: true,
            }],
        )
        .unwrap();
    assert!(prov_ok.ssh_keys().known_hosts_path().exists());
    prov_ok.teardown("ec2-ok-1").unwrap();
    {
        let st = prov_ok.api().state.lock().unwrap();
        assert!(st.instances.is_empty());
        assert_eq!(st.terminated.len(), 3);
    }

    // 3. Mid-provisioning failure terminates already-launched EC2 instances:
    let api_fail = MockEc2Api::new(0.70, 0.35);
    api_fail.state.lock().unwrap().fail_launch_after = Some(2);
    let prov_fail = Ec2Provider::with_ssh_keys(
        api_fail,
        RecordingRunner::new(),
        sample_ec2_cfg(20.0),
        test_ssh_keys(),
    )
    .unwrap();
    assert!(prov_fail.provision(&sample_topo("ec2-partial")).is_err());
    {
        let st = prov_fail.api().state.lock().unwrap();
        assert_eq!(st.launched.len(), 2);
        assert_eq!(st.terminated.len(), 2);
        assert!(st.instances.is_empty());
    }

    // 4. Terminal state & pending timeout handling:
    let api_term = MockEc2Api::new(0.70, 0.35);
    api_term.state.lock().unwrap().override_state = Some("terminated".to_owned());
    let prov_term = Ec2Provider::with_ssh_keys(
        api_term,
        RecordingRunner::new(),
        sample_ec2_cfg(20.0),
        test_ssh_keys(),
    )
    .unwrap();
    assert!(prov_term.provision(&sample_topo("ec2-term")).is_err());
    assert_eq!(prov_term.api().state.lock().unwrap().terminated.len(), 3);

    let api_pend = MockEc2Api::new(0.70, 0.35);
    api_pend.state.lock().unwrap().override_state = Some("pending".to_owned());
    let prov_pend = Ec2Provider::with_ssh_keys(
        api_pend,
        RecordingRunner::new(),
        sample_ec2_cfg(20.0),
        test_ssh_keys(),
    )
    .unwrap();
    assert!(matches!(
        prov_pend.provision(&sample_topo("ec2-pend")),
        Err(ProviderError::Timeout { .. })
    ));

    // 5. AwsCliEc2Client explicit-argv & JSON parser checks:
    let cli_runner = RecordingRunner::new();
    cli_runner.set_stdout(
        "ec2 run-instances",
        r#"{"Instances":[{"InstanceId":"i-abc123456"}]}"#,
    );
    cli_runner.set_stdout(
        "ec2 describe-instances",
        r#"{"Reservations":[{"Instances":[{"InstanceId":"i-abc123456","InstanceType":"c7i.4xlarge","State":{"Name":"running"},"PrivateIpAddress":"10.0.1.5","PublicIpAddress":"198.51.100.5","Tags":[{"Key":"tokio-tune","Value":"true"},{"Key":"run_id","Value":"r1"}]}]}]}"#,
    );
    let mut rates = BTreeMap::new();
    rates.insert("c7i.4xlarge".to_owned(), 0.714);
    let ec2_cli = AwsCliEc2Client::with_runner(cli_runner, rates);
    let mut tags = BTreeMap::new();
    tags.insert("tokio-tune".to_owned(), "true".to_owned());
    tags.insert("run_id".to_owned(), "r1".to_owned());
    tags.insert("role".to_owned(), "server".to_owned());
    tags.insert("expires_at".to_owned(), "1800000000".to_owned());
    let id = ec2_cli
        .run_instance(&Ec2RunInstanceRequest {
            region: "us-east-1".to_owned(),
            ami_id: "ami-123".to_owned(),
            instance_type: "c7i.4xlarge".to_owned(),
            subnet_id: "subnet-123".to_owned(),
            security_group_ids: vec!["sg-123".to_owned()],
            placement_group: Some("pg-1".to_owned()),
            user_data: "#!/bin/sh\n".to_owned(),
            tags,
        })
        .unwrap();
    assert_eq!(id, "i-abc123456");
    let desc = ec2_cli
        .describe_instance("us-east-1", "i-abc123456")
        .unwrap();
    assert_eq!(desc.private_ip.as_deref(), Some("10.0.1.5"));
    assert_eq!(
        ec2_cli
            .describe_instances_by_run("us-east-1", "r1")
            .unwrap()
            .len(),
        1
    );
    ec2_cli
        .terminate_instances("us-east-1", &["i-abc123456".to_owned()])
        .unwrap();
    assert_eq!(
        ec2_cli
            .get_hourly_price_usd("us-east-1", "c7i.4xlarge")
            .unwrap(),
        0.714
    );
    assert!(
        ec2_cli
            .get_hourly_price_usd("us-east-1", "unknown")
            .is_err()
    );
    assert!(parse_ec2_run_instance_id(&serde_json::json!({})).is_err());
    assert!(parse_ec2_instances_json("us-east-1", &serde_json::json!({})).is_err());
}

#[test]
fn static_security_check_confirms_zero_pull_request_triggers_on_prod_confirm_workflow() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = repo_root.join("scripts/ci/check-prod-confirm-workflow.sh");
    let prod_wf = repo_root.join(".github/workflows/tokio-tune-prod-confirm.yml");
    let pr_wf = repo_root.join(".github/workflows/tokio-tune.yml");
    let docs_path = repo_root.join("docs/self-hosted-runners.md");

    // Deployment docs cover runner-group restriction & trusted repo fallback (§9.5):
    let docs = fs::read_to_string(&docs_path).unwrap();
    assert!(docs.contains("Runner-Group Workflow Restriction"));
    assert!(docs.contains("Separate Trusted Repository Fallback"));
    assert!(docs.contains("pull_request"));

    // Live repo workflows pass static security verification:
    let out = Command::new("sh")
        .arg(&script)
        .arg(&prod_wf)
        .arg(&pr_wf)
        .output()
        .expect("run check-prod-confirm-workflow.sh");
    assert!(
        out.status.success(),
        "check-prod-confirm-workflow.sh failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Negative mutation tests:
    let dir = temp_dir("prod-wf-mut");
    let prod_raw = fs::read_to_string(&prod_wf).unwrap();
    let pr_raw = fs::read_to_string(&pr_wf).unwrap();

    // A. Adding `pull_request:` trigger to prod-confirm -> MUST FAIL!
    let bad_pr = dir.join("bad-prod-pr.yml");
    fs::write(
        &bad_pr,
        prod_raw.replacen("on:\n", "on:\n  pull_request:\n", 1),
    )
    .unwrap();
    assert!(
        !Command::new("sh")
            .arg(&script)
            .arg(&bad_pr)
            .arg(&pr_wf)
            .output()
            .unwrap()
            .status
            .success(),
        "checker must reject pull_request trigger on self-hosted prod-confirm workflow"
    );

    // B. Removing protected `environment: prod-confirm` -> MUST FAIL!
    let bad_env = dir.join("bad-prod-env.yml");
    fs::write(
        &bad_env,
        prod_raw.replace("environment: prod-confirm", "# removed env"),
    )
    .unwrap();
    assert!(
        !Command::new("sh")
            .arg(&script)
            .arg(&bad_env)
            .arg(&pr_wf)
            .output()
            .unwrap()
            .status
            .success(),
        "checker must reject missing `environment: prod-confirm`"
    );

    // C. Adding `self-hosted` runner to PR-triggered `tokio-tune.yml` -> MUST FAIL!
    let bad_pr_sh = dir.join("bad-pr-self-hosted.yml");
    fs::write(
        &bad_pr_sh,
        pr_raw.replacen("runs-on: ubuntu-24.04", "runs-on: [self-hosted, linux]", 1),
    )
    .unwrap();
    assert!(
        !Command::new("sh")
            .arg(&script)
            .arg(&prod_wf)
            .arg(&bad_pr_sh)
            .output()
            .unwrap()
            .status
            .success(),
        "checker must reject self-hosted runner labels on PR-triggered tokio-tune.yml"
    );

    // D. Falling back `confirm.runs-on` to standard `ubuntu-24.04` -> MUST FAIL!
    let bad_std_runner = dir.join("bad-prod-std-runner.yml");
    fs::write(
        &bad_std_runner,
        prod_raw.replacen(
            "runs-on: ${{ fromJson(needs.resolve-runner.outputs.confirm_runner_labels) }}",
            "runs-on: ubuntu-24.04",
            1,
        ),
    )
    .unwrap();
    assert!(
        !Command::new("sh")
            .arg(&script)
            .arg(&bad_std_runner)
            .arg(&pr_wf)
            .output()
            .unwrap()
            .status
            .success(),
        "checker must reject falling back confirm runs-on to standard ubuntu-24.04"
    );

    // E. Dropping `--ca-cert ./.tokio-tune-work/ca.pem` from `confirm` -> MUST FAIL!
    let bad_no_ca = dir.join("bad-prod-no-ca.yml");
    fs::write(
        &bad_no_ca,
        prod_raw.replace("--ca-cert ./.tokio-tune-work/ca.pem", ""),
    )
    .unwrap();
    assert!(
        !Command::new("sh")
            .arg(&script)
            .arg(&bad_no_ca)
            .arg(&pr_wf)
            .output()
            .unwrap()
            .status
            .success(),
        "checker must reject missing --ca-cert in prod-confirm confirm step"
    );

    // F. Hard-coding `prod-confirm-bin-X64` in `confirm` -> MUST FAIL (breaks ARM64 larger runners)!
    let bad_x64_only = dir.join("bad-prod-x64-only.yml");
    fs::write(
        &bad_x64_only,
        prod_raw.replace(
            "name: prod-confirm-bin-${{ runner.arch }}",
            "name: prod-confirm-bin-X64",
        ),
    )
    .unwrap();
    assert!(
        !Command::new("sh")
            .arg(&script)
            .arg(&bad_x64_only)
            .arg(&pr_wf)
            .output()
            .unwrap()
            .status
            .success(),
        "checker must reject hard-coding prod-confirm-bin-X64 instead of runner.arch"
    );

    // G. Dropping `ubuntu-24.04-arm` from `build` matrix -> MUST FAIL!
    let bad_no_arm = dir.join("bad-prod-no-arm.yml");
    fs::write(
        &bad_no_arm,
        prod_raw.replacen(
            "runner: [ubuntu-24.04, ubuntu-24.04-arm]",
            "runner: [ubuntu-24.04]",
            1,
        ),
    )
    .unwrap();
    assert!(
        !Command::new("sh")
            .arg(&script)
            .arg(&bad_no_arm)
            .arg(&pr_wf)
            .output()
            .unwrap()
            .status
            .success(),
        "checker must reject omitting ubuntu-24.04-arm from build matrix"
    );

    // H. Omitting `--runner-arch "$RUNNER_ARCH_TOKEN"` from `plan` -> MUST FAIL!
    let bad_plan_no_arch = dir.join("bad-prod-plan-no-arch.yml");
    fs::write(
        &bad_plan_no_arch,
        prod_raw.replacen(
            "            --runner \"$PLAN_RUNNER_LABEL\" \\\n            --runner-arch \"$RUNNER_ARCH_TOKEN\" \\",
            "            --runner \"$PLAN_RUNNER_LABEL\" \\",
            1,
        ),
    )
    .unwrap();
    assert!(
        !Command::new("sh")
            .arg(&script)
            .arg(&bad_plan_no_arch)
            .arg(&pr_wf)
            .output()
            .unwrap()
            .status
            .success(),
        "checker must reject omitting --runner-arch from cargo-tokio-tune plan"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prod_confirm_workflow_resolve_runner_step_rejects_missing_or_standard_labels() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let prod_wf = repo_root.join(".github/workflows/tokio-tune-prod-confirm.yml");

    // Extract the exact `run:` script from `Resolve production confirmation runner`.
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
for step in doc["jobs"]["resolve-runner"]["steps"]:
    if isinstance(step, dict) and step.get("name") == "Resolve production confirmation runner":
        sys.stdout.write(step["run"])
        sys.exit(0)
sys.exit(1)
"#,
        )
        .arg(&prod_wf)
        .output()
        .expect("extract resolve runner step from tokio-tune-prod-confirm.yml");
    assert!(
        extract.status.success(),
        "failed to extract runner resolution step: {}",
        String::from_utf8_lossy(&extract.stderr)
    );
    let script = String::from_utf8(extract.stdout).unwrap();
    let dir = temp_dir("prod-resolve-runner");

    let run_case = |tier: &str, input_label: &str, var_label: &str| -> (bool, String, String) {
        let gh_out = dir.join("github_output");
        let _ = fs::remove_file(&gh_out);
        let out = Command::new("sh")
            .arg("-c")
            .arg(&script)
            .env("INPUT_RUNNER_TIER", tier)
            .env("INPUT_LARGER_RUNNER_LABEL", input_label)
            .env("CONFIGURED_LARGER_RUNNER_LABEL", var_label)
            .env("GITHUB_OUTPUT", &gh_out)
            .output()
            .unwrap();
        let outputs = fs::read_to_string(&gh_out).unwrap_or_default();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), outputs, stderr)
    };

    // 1. Missing PROD_CONFIRM_LARGER_RUNNER_LABEL on larger-hosted -> MUST FAIL clearly.
    let (ok, _, err) = run_case("larger-hosted", "", "");
    assert!(!ok, "missing larger runner label must fail");
    assert!(
        err.contains("PROD_CONFIRM_LARGER_RUNNER_LABEL"),
        "error should name PROD_CONFIRM_LARGER_RUNNER_LABEL, got: {err}"
    );

    // 2. Scheduled run (empty INPUT_RUNNER_TIER) without PROD_CONFIRM_LARGER_RUNNER_LABEL -> MUST FAIL!
    let (ok, _, err) = run_case("", "", "");
    assert!(!ok, "scheduled run without larger runner label must fail");
    assert!(err.contains("PROD_CONFIRM_LARGER_RUNNER_LABEL"));

    // 3. Standard GitHub-hosted runner label (`ubuntu-24.04`, `ubuntu-latest`) -> MUST FAIL!
    for std_lbl in ["ubuntu-24.04", "ubuntu-24.04-arm", "ubuntu-latest"] {
        let (ok, _, err) = run_case("larger-hosted", "", std_lbl);
        assert!(
            !ok,
            "standard runner label `{std_lbl}` must be rejected for larger-hosted tier"
        );
        assert!(
            err.contains("standard GitHub-hosted runner"),
            "unexpected error for `{std_lbl}`: {err}"
        );
    }

    // 4. Configured larger runner label on scheduled run (empty INPUT_RUNNER_TIER) -> SUCCEEDS!
    let (ok, outputs, err) = run_case("", "", "ubuntu-24.04-16core");
    assert!(ok, "configured larger runner label should succeed: {err}");
    assert!(outputs.contains(r#"confirm_runner_labels=["ubuntu-24.04-16core"]"#));
    assert!(outputs.contains("plan_runner_label=ubuntu-24.04-16core"));

    // 5. Explicit workflow_dispatch larger_runner_label overrides repo var -> SUCCEEDS!
    let (ok, outputs, err) = run_case(
        "larger-hosted",
        "ubuntu-24.04-32core",
        "ubuntu-24.04-16core",
    );
    assert!(
        ok,
        "dispatch larger_runner_label override should succeed: {err}"
    );
    assert!(outputs.contains(r#"confirm_runner_labels=["ubuntu-24.04-32core"]"#));
    assert!(outputs.contains("plan_runner_label=ubuntu-24.04-32core"));

    // 6. Self-hosted tier -> resolves to pinned self-hosted label set!
    let (ok, outputs, err) = run_case("self-hosted", "", "");
    assert!(ok, "self-hosted tier should succeed: {err}");
    assert!(
        outputs.contains(
            r#"confirm_runner_labels=["self-hosted","linux","x64","tokio-tune-prod-confirm"]"#
        ),
        "unexpected self-hosted outputs: {outputs}"
    );
    assert!(outputs.contains("plan_runner_label=tokio-tune-prod-confirm"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prod_confirm_plan_honors_explicit_runner_arch_for_custom_arm64_label() {
    use cargo_tokio_tune::cli::run_with_args;
    use cargo_tokio_tune::pipeline::{PlanManifest, validate_shard_output_path};

    let dir = temp_dir("prod-large-arm64");
    let cfg_path = dir.join("tokio-tune.toml");
    let profile_path = dir.join("profile.toml");
    let plan_arm64_path = dir.join("plan-arm64.json");
    let plan_inferred_path = dir.join("plan-inferred.json");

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
name = "lan"
netem = { delay = "1ms" }
[slo]
p99 = "50ms"
"#,
    )
    .unwrap();
    fs::write(&profile_path, "schema_version = 2\n").unwrap();

    // 1. Custom label `prod-large` on an ARM64 larger runner with explicit `--runner-arch ARM64`:
    //    must retain `prod-large` as metadata while generating `shard-0-ARM64` and `confirm-0-ARM64.jsonl`.
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "--config",
            cfg_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--service",
            "ref-server",
            "--run-id",
            "prod-arm64-1",
            "--shards",
            "1",
            "--min-shards-per-class",
            "1",
            "--confirm-replicates",
            "6",
            "--runner",
            "prod-large",
            "--runner-arch",
            "ARM64",
            "--profile",
            profile_path.to_str().unwrap(),
            "--out",
            plan_arm64_path.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();

    let plan = PlanManifest::from_file(&plan_arm64_path).unwrap();
    assert_eq!(plan.runners, vec!["prod-large".to_owned()]);
    assert_eq!(plan.matrix.runner, vec!["prod-large".to_owned()]);
    assert_eq!(plan.expected_confirm_shards.len(), 1);
    let exp = &plan.expected_confirm_shards[0];
    assert_eq!(
        exp.runner, "prod-large",
        "custom runner label must be retained as metadata"
    );
    assert_eq!(exp.arch, "ARM64");
    assert_eq!(exp.shard_id, "shard-0-ARM64");
    assert_eq!(exp.expected_file, "confirm-0-ARM64.jsonl");

    // Subsequent `confirm --shard 0 --runner-arch ARM64 --out confirm-0-ARM64.jsonl` validates cleanly!
    let validated_shard_id = validate_shard_output_path(
        "confirm",
        0,
        "ARM64",
        &plan.expected_confirm_shards,
        Some(Path::new("confirm-0-ARM64.jsonl")),
    )
    .unwrap();
    assert_eq!(validated_shard_id, "shard-0-ARM64");

    // 2. Contrast: without `--runner-arch`, `prod-large` infers X64 and rejects `confirm-0-ARM64.jsonl`.
    out.clear();
    err.clear();
    run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "--config",
            cfg_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--service",
            "ref-server",
            "--run-id",
            "prod-arm64-2",
            "--shards",
            "1",
            "--min-shards-per-class",
            "1",
            "--confirm-replicates",
            "6",
            "--runner",
            "prod-large",
            "--profile",
            profile_path.to_str().unwrap(),
            "--out",
            plan_inferred_path.to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    )
    .unwrap();
    let inferred = PlanManifest::from_file(&plan_inferred_path).unwrap();
    assert_eq!(inferred.expected_confirm_shards[0].arch, "X64");
    assert!(
        validate_shard_output_path(
            "confirm",
            0,
            "ARM64",
            &inferred.expected_confirm_shards,
            Some(Path::new("confirm-0-ARM64.jsonl")),
        )
        .is_err(),
        "without explicit --runner-arch, ARM64 confirm on prod-large is rejected by inferred X64 plan"
    );

    // 3. Ambiguous `--runner-arch` combined with multiple `--runner` labels must fail closed.
    out.clear();
    err.clear();
    let multi_err = run_with_args(
        [
            "cargo-tokio-tune",
            "plan",
            "--config",
            cfg_path.to_str().unwrap(),
            "--mode",
            "verify",
            "--service",
            "ref-server",
            "--run-id",
            "prod-arm64-3",
            "--shards",
            "1",
            "--runner",
            "ubuntu-24.04",
            "--runner",
            "ubuntu-24.04-arm",
            "--runner-arch",
            "ARM64",
            "--profile",
            profile_path.to_str().unwrap(),
            "--out",
            dir.join("never.json").to_str().unwrap(),
        ],
        &mut out,
        &mut err,
    );
    assert!(
        multi_err.is_err(),
        "passing --runner-arch with multiple --runner labels must be rejected"
    );

    let _ = fs::remove_dir_all(&dir);
}
