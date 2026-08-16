# Threat Model

Scope: a self-contained, lab-isolated 5G core + RAN simulator. This document frames
what the harness tests and why, using the 3GPP/ETSI security architecture as the
reference.

## Assets

| Asset | Why it matters |
|-------|----------------|
| Subscriber credentials (K/OPc in UDR) | Compromise enables impersonation/cloning |
| SBI (HTTP/2 between NFs) | Control-plane RPC; unauthenticated access = full core control |
| N2 (NGAP over SCTP) | gNB↔AMF signalling; spoofing enables fake base station effects |
| N3 (GTP-U) user plane | Subscriber traffic; injection/interception breaks confidentiality |
| Open5GS management/DB (MongoDB) | Direct subscriber DB tampering |

## Trust boundaries

```
[ UE ] ──Uu──▶ [ gNB ] ──N2/N3──▶ [ 5G Core NFs ] ──SBI──▶ [ other NFs ]
   ▲                ▲                     ▲                      ▲
 radio           RAN↔core             intra-core             DB access
 boundary        boundary             boundary               boundary
```

The harness attacker VM sits on the RAN↔core segment — the most realistic position
for an adversary who has compromised transport between a base station and the core.

## Adversary capabilities modeled

1. **Network-adjacent scanner** — can reach SBI/N2/N3 segments; enumerates services.
2. **On-path attacker** — ARP-spoofs the RAN↔core link (Ettercap) to intercept/relay.
3. **Malicious/compromised NF or peer** — sends unauthenticated SBI requests.
4. **GTP-U injector** — crafts GTP-U packets toward the UPF's N3 endpoint.

Out of scope: radio-layer (RF) attacks requiring SDR hardware, physical access,
and supply-chain compromise of the Open5GS/srsRAN binaries themselves.

## Threats → tests mapping (summary)

| # | Threat | Harness test case | Frameworks |
|---|--------|-------------------|-----------|
| T1 | Unauthenticated/plaintext SBI exposure | `tc_sbi_tls_exposure` | 3GPP 33.501 §13.1, ETSI 133-501, NIST SC-8 |
| T2 | NF service enumeration | `tc_nf_port_scan` | NIST RA-5, CM-7 |
| T3 | N2/NGAP SCTP reachable from untrusted segment | `tc_ngap_exposure` | 3GPP 33.501 §9, NIST AC-4 |
| T4 | GTP-U injection reachability on N3 | `tc_gtpu_injection` | 3GPP 33.501 §9.3, NIST SC-7 |
| T5 | RAN↔core link ARP-spoofable (MitM) | `tc_arp_mitm` | ETSI 133-501, NIST SC-8, SC-7 |
| T6 | Default/weak subscriber provisioning | `tc_default_subscriber` | 3GPP 33.501 §6, NIST IA-5 |
| T7 | Management DB (MongoDB) exposed | `tc_db_exposure` | NIST AC-3, SC-7 |
| T8 | Missing/weak SBI mutual TLS (NF auth) | `tc_sbi_mtls` | 3GPP 33.501 §13.3, NIST IA-9 |

Full, testable detail lives in [test-cases.md](test-cases.md) and
`harness/mappings/`.

## Residual risk & isolation

The testbed is only safe because it is isolated. The Terraform lab bridge has no
route to the host uplink, and NetworkPolicies restrict pod-to-pod traffic to the
required 5G reference points. Removing that isolation is out of scope and unsafe.
