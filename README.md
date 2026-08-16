# 5G Security Micro Cloud Testbed

A reproducible, cloud-native testbed for **5G core security research**. It stands up a
standalone [Open5GS](https://open5gs.org/) 5G core, an [srsRAN](https://www.srsran.com/)
gNB + UE simulator, and a **Python/Bash security test harness** whose test cases are
mapped to **NIST SP 800-53**, **ETSI TS 133-501**, and **3GPP TS 33.501** controls.

Everything is provisioned with **one-touch IaC** (Terraform + Ansible) onto KVM/Proxmox
VMs, and the 5G workloads run as a **Kubernetes micro cloud** (k3s) so the whole
environment is declarative, version-controlled, and disposable.

```
┌──────────────────────────────────────────────────────────────────────┐
│                      5G Security Micro Cloud Testbed                   │
│                                                                        │
│   Terraform ──▶ KVM / Proxmox VMs ──▶ Ansible ──▶ k3s micro cloud     │
│                                                          │             │
│        ┌─────────────────────────────────────────────────┘            │
│        ▼                                                               │
│   ┌──────────────┐   N2/N3   ┌──────────────┐    Uu    ┌───────────┐  │
│   │  Open5GS 5GC │◀─────────▶│  srsRAN gNB  │◀────────▶│ srsUE (UE)│  │
│   │ AMF SMF UPF  │           │   (RAN sim)  │          │           │  │
│   │ NRF AUSF UDM │           └──────────────┘          └───────────┘  │
│   └──────┬───────┘                                                     │
│          │ observed by                                                 │
│          ▼                                                             │
│   ┌────────────────────────────────────────────────────────────────┐ │
│   │  Security Harness (Nmap · Ettercap · custom probes)             │ │
│   │  test cases ─▶ NIST 800-53 · ETSI 133-501 · 3GPP 33.501         │ │
│   └────────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────┘
```

## Why this exists

5G cores expose a large, HTTP/2-based Service Based Architecture (SBI) plus GTP-U user
plane. This testbed lets you **safely** run offensive tooling against a self-contained
5G network and produce **audit-ready evidence** that maps every finding back to a
recognized control framework.

## Quick start (demo mode — runs anywhere)

You do **not** need KVM or a real 5G core to see the harness work. A mock target
simulates a 5G core's exposed surface so the full detect → map → report pipeline runs
on any laptop.

```bash
cd harness
python -m pip install -r requirements.txt
python -m core.runner --target mock --suite baseline --report out/report.html
```

Open `harness/out/report.html` — you'll get a control-mapped findings report and a
JUnit XML file for CI.

## Full deployment (real testbed)

```bash
# 1. Provision VMs (KVM/libvirt shown; Proxmox variant in infra/terraform)
cd infra/terraform && terraform init && terraform apply

# 2. Configure everything: k3s + Open5GS + srsRAN + harness
cd ../ansible && ansible-playbook -i inventory.ini site.yml

# 3. Run the real security suite against the deployed core
cd ../../harness
python -m core.runner --target 10.10.0.10 --suite full --report out/report.html
```

See [docs/runbook.md](docs/runbook.md) for the step-by-step operator guide.

## Repository layout

| Path | What's in it |
|------|--------------|
| `infra/terraform/` | KVM/libvirt + Proxmox VM provisioning (one-touch) |
| `infra/ansible/`   | Roles for k3s, Open5GS, srsRAN, and the harness |
| `k8s/`             | Kubernetes manifests for the 5G micro cloud + monitoring |
| `harness/`         | Python/Bash security test harness + control mappings |
| `dashboard/`       | Lightweight live results dashboard |
| `docs/`            | Architecture, threat model, test-case matrix, runbook |

## Safety & scope

This testbed is for **authorized security research on infrastructure you own**. It
deploys an isolated, self-contained 5G network. Do **not** point the harness at
production networks or spectrum you are not licensed to use. See
[docs/threat-model.md](docs/threat-model.md).

## License

MIT — see [LICENSE](LICENSE).
