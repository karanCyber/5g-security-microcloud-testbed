# Architecture

## Layers

The testbed is built in four declarative layers. Each layer is independently
reproducible and version-controlled.

```
Layer 4  Security Harness   Python/Bash · Nmap · Ettercap · control mapping
Layer 3  5G Workloads       Open5GS 5GC + srsRAN gNB/UE  (k3s Deployments)
Layer 2  Micro Cloud        k3s single/multi-node Kubernetes
Layer 1  Infrastructure     KVM/libvirt or Proxmox VMs  (Terraform + Ansible)
```

## Layer 1 — Infrastructure (Terraform + Ansible)

- **Terraform** provisions VMs. Two backends are provided:
  - `libvirt` (local KVM host) — default, zero cost.
  - `proxmox` — for a lab cluster; toggled via `var.provider_backend`.
- Each VM gets a cloud-init seed (hostname, SSH key, static IP on the lab bridge).
- **Ansible** takes the raw VMs and turns them into a working cluster: installs
  containerd + k3s, applies kernel/sysctl tuning required by the UPF (GTP-U,
  IP forwarding), and deploys the 5G workloads.

VM roles:

| VM              | vCPU | RAM  | Purpose                                  |
|-----------------|------|------|------------------------------------------|
| `mc-control`    | 2    | 4 GB | k3s server, Open5GS control plane NFs    |
| `mc-user`       | 2    | 4 GB | UPF (user plane), needs GTP-U + fwd      |
| `mc-ran`        | 2    | 4 GB | srsRAN gNB + srsUE simulator             |
| `mc-attacker`   | 2    | 4 GB | Security harness (Nmap, Ettercap)        |

## Layer 2 — Micro cloud (k3s)

k3s is chosen over full Kubernetes because the testbed is meant to run on a laptop
or a small lab. It still gives real, declarative orchestration: Deployments,
Services, ConfigMaps, NetworkPolicies. The UPF runs with `NET_ADMIN` and a
`hostNetwork` path so GTP-U tunnels terminate correctly.

## Layer 3 — 5G core & RAN

- **Open5GS** provides the 5G Core: NRF, AMF, SMF, UPF, AUSF, UDM, UDR, PCF, BSF, NSSF.
  The Service Based Interface (SBI) is HTTP/2 between NFs.
- **srsRAN** provides a simulated gNB and UE. The gNB attaches to the AMF over N2
  (NGAP/SCTP) and to the UPF over N3 (GTP-U). srsUE registers and establishes a
  PDU session so there is real signalling and user-plane traffic to test against.

Subscriber provisioning (IMSI, K, OPc) is loaded into the Open5GS UDR so the
simulated UE can authenticate — see `k8s/open5gs/subscribers-configmap.yaml`.

## Layer 4 — Security harness

The harness is the star of the demo. It:

1. **Discovers** the 5G surface (Nmap: SBI HTTP/2 ports, NGAP/SCTP, GTP-U/2152).
2. **Probes** for weaknesses (open SBI without TLS, default subscriber creds,
   ARP-spoofable RAN↔core links via Ettercap, GTP-U injection reachability).
3. **Maps** every result to NIST SP 800-53 / ETSI TS 133-501 / 3GPP TS 33.501.
4. **Reports** an HTML report + JUnit XML (CI) + JSON (dashboard).

A `mock` target implements the same exposed surface in-process so the pipeline is
demonstrable without any 5G infrastructure.

## Data flow of a test run

```
runner.py
  ├─ load suite (baseline|full) + control mappings
  ├─ for each TestCase:
  │     probe(target) ──▶ Finding{status, evidence, severity}
  │     attach control refs (NIST/ETSI/3GPP)
  ├─ aggregate ──▶ Report
  └─ emit: report.html · results.json · junit.xml
```

## Networking model

```
 mc-ran ──N2 (SCTP/38412)──▶ mc-control (AMF)
 mc-ran ──N3 (GTP-U/2152)──▶ mc-user   (UPF)
 mc-attacker ── scans/spoofs ─▶ N2/N3/SBI segments (lab bridge, isolated)
```

The lab bridge (`virbr-5g`) is isolated from the host's uplink so offensive traffic
never leaves the testbed.
