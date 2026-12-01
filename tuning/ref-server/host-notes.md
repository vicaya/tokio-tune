# Host Tuning Notes — `ref-server`

These items live outside `sysctl.d` (NIC/driver or live qdisc state) and are
advisory only. Validate changes under load before rolling out fleet-wide.

- **Design envelope:** `target_rtt = 80ms`, `target_bandwidth = 1Gbit` (`bdp ~= 10000000B`)
- **Target kernel:** `6.8.0`
- **Target kernel page size:** `4KiB` (4096 bytes)
- **Target Kubernetes version:** `1.32`

## 1. Applying `sysctl/99-<svc>.conf` and live qdisc

```bash
sudo install -m 0644 sysctl/99-ref-server.conf /etc/sysctl.d/99-ref-server.conf
sudo sysctl --load=/etc/sysctl.d/99-ref-server.conf
```

## 2. NIC interrupt coalescing (`ethtool -C`)

- Inspect current coalescing: `ethtool -c <nic>`.
- Lower `rx-usecs` / `tx-usecs` (or enable `adaptive-rx on`) when optimizing for low-load p99 latency; higher coalescing reduces CPU overhead at high packet rates.

## 3. RPS / XPS and IRQ affinity

- Pin NIC RX/TX queues to dedicated cores with `irqbalance` disabled or tuned (`smp_affinity_list`) so Tokio workers and NIC interrupts do not contend on the same L1/L2 cache.
- On multi-queue NICs, align RSS queue count with `worker_threads` and configure XPS (`/sys/class/net/<nic>/queues/tx-*/xps_cpus`) to keep TX completions local to the sending core.
- On single-queue virtual NICs, consider RPS (`/sys/class/net/<nic>/queues/rx-0/rps_cpus`) only after verifying idle CPU/request stays neutral.

## 4. QUIC / UDP GSO & GRO offloads

- `quinn-udp` uses Linux UDP GSO (kernel >= 4.18) and UDP GRO (kernel >= 5.0) to amortize syscall overhead.
- Verify NIC offload state via `ethtool -k <nic> | grep -E 'udp-segmentation|generic-receive-offload|udp-gro'`.

## HTTP/2 userspace memory budget

HTTP/2 flow-control windows live in userspace and are intentionally **not** coupled to `net.ipv4.tcp_rmem`.

| Section | Expected conns | Connection window | Worst-case userspace memory | Mode |
|---|---:|---:|---:|---|
| `h2.grpc` | 1000 | 40000000B | 39062500KiB | static |

## Kubernetes deployment summary

- **Safe namespaced (`k8s-sysctls.yaml` PodSpec `securityContext` fragment):** 3 sysctl(s) — safe by default on Kubernetes 1.32; merge before Pod creation or into a controller's `spec.template.spec.securityContext`.
- **Unsafe namespaced (`k8s-unsafe-sysctls.yaml`):** 4 sysctl(s) — opt-in only via kubelet `allowedUnsafeSysctls`.
- **Host-only (`k8s-node-sysctls.yaml`):** 5 sysctl(s) — apply on nodes or via privileged DaemonSet.
