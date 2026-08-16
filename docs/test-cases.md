# Test-Case Matrix

Every harness test cites at least one control from each relevant framework. IDs
match `harness/testcases/cases.py`; suites are defined in `harness/mappings/suite.yaml`.

| ID | Test | Detects | NIST SP 800-53 | ETSI TS 133-501 | 3GPP TS 33.501 | Suite |
|----|------|---------|----------------|-----------------|----------------|-------|
| `tc_nf_port_scan` | 5G NF service enumeration | Over-exposed NF ports | RA-5, CM-7 | — | — | baseline, full |
| `tc_sbi_tls_exposure` | SBI TLS exposure | Cleartext HTTP/2 SBI | SC-8 | 6.7 | 13.1 | baseline, full |
| `tc_sbi_mtls` | SBI mutual TLS / NF auth | Missing NF mTLS/OAuth2 | IA-9 | 6.7 | 13.3 | full |
| `tc_ngap_exposure` | N2/NGAP exposure | SCTP reachable off-segment | AC-4 | 9.2 | 9 | baseline, full |
| `tc_gtpu_injection` | GTP-U injection (N3) | UPF accepts unfiltered GTP-U | SC-7 | 9.3 | 9.3 | full |
| `tc_arp_mitm` | RAN↔core on-path | ARP-spoofable transport | SC-7, SC-8 | 5.1 | — | full |
| `tc_db_exposure` | Subscriber DB exposure | MongoDB reachable/no-auth | AC-3, SC-7 | — | — | baseline, full |
| `tc_default_subscriber` | Default mgmt creds | Default WebUI credentials | IA-5 | — | 6 | baseline, full |

## How a test decides its verdict

- **FAIL** — a weakness was positively observed (e.g. SBI answered without TLS).
- **WARN** — reachable but inconclusive; needs manual confirmation.
- **PASS** — the control appears satisfied (e.g. SBI enforced TLS).
- **SKIP** — not applicable to this target (service absent).

## Adding a test case

1. Write a function `(_your_test)(t: Target) -> Finding` in `harness/testcases/cases.py`.
2. Cite controls with `_c(FRAMEWORK, control, title)`.
3. Register it in the list at the bottom of the module and add its ID to a suite
   in `harness/mappings/suite.yaml`.
4. It will be picked up automatically — no other wiring needed.
