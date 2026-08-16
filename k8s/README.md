# Kubernetes manifests (the "micro cloud")

Applied by the Ansible `open5gs` / `srsran` roles onto k3s. You can also apply
them by hand against any cluster:

```bash
kubectl apply -f open5gs/namespace.yaml
kubectl apply -f open5gs/
kubectl apply -f srsran/
```

| Directory | Contents |
|-----------|----------|
| `open5gs/` | 5G core: namespace, config, subscribers, NF Deployments/Services |
| `srsran/`  | Simulated gNB + UE (ZMQ radio, no SDR hardware needed) |
| `monitoring/` | Scheduled harness run (CronJob) + results PVC |

## Hardening toggle

`open5gs/networkpolicy.yaml` is the hardened posture and is **not** applied by
default — leaving it off gives the harness findings to demonstrate. Apply it to
watch several tests flip toward PASS:

```bash
kubectl apply -f open5gs/networkpolicy.yaml
```
