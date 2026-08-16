# Operator Runbook

## 0. Prerequisites
- A KVM host (libvirt) **or** a Proxmox node.
- `terraform >= 1.4`, `ansible >= 2.14`, an SSH keypair, `kubectl`.
- ~16 GB RAM free for the four VMs.

## 1. Provision infrastructure
```bash
cd infra/terraform
cp example.tfvars terraform.tfvars   # edit paths/URIs
terraform init
terraform apply
terraform output vm_ips               # sanity-check IPs match inventory.ini
```

## 2. Build the micro cloud + 5G core
```bash
cd ../ansible
ansible-playbook -i inventory.ini site.yml
```
This installs k3s, tunes the kernel for GTP-U, deploys Open5GS + srsRAN, and
installs the harness on the attacker VM.

## 3. Confirm the core is up
```bash
ssh labadmin@10.10.0.10 \
  'sudo KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl -n 5gc get pods'
```
Expect NRF/AMF/SMF/UPF and srsran-gnb/srsue `Running`.

## 4. Run the security suite
```bash
# From the attacker VM (installed as /usr/local/bin/run-5g-scan):
ssh labadmin@10.10.0.20 'run-5g-scan 10.10.0.10 full'
# ...or from your workstation against the AMF:
cd ../../harness && python -m core.runner --target 10.10.0.10 --suite full \
  --report out/report.html
```

## 5. Demonstrate remediation
Apply the hardened NetworkPolicy and re-run — findings should shrink:
```bash
ssh labadmin@10.10.0.10 \
  'sudo KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl apply -f /opt/5g/k8s/open5gs/networkpolicy.yaml'
python -m core.runner --target 10.10.0.10 --suite full --report out/report-after.html
```
Diff `report.html` vs `report-after.html` for before/after evidence.

## 6. Tear down
```bash
cd infra/terraform && terraform destroy
```

## Troubleshooting
| Symptom | Fix |
|---------|-----|
| gNB won't attach to AMF | Check N2 SCTP path; `kubectl -n 5gc logs deploy/amf` |
| UPF crashloop | Node missing `gtp` module / `ip_forward`; re-run `k8s_node` role |
| Harness can't reach ports | Confirm attacker VM is on the lab bridge, not NAT |
