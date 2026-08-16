"""Concrete 5G security test cases.

Each case returns a Finding and cites NIST / ETSI / 3GPP controls. Cases are
mock-aware via the probes layer, so `--target mock` exercises all of them.
"""
from __future__ import annotations

from core.model import ControlRef, Finding, Severity, Status, Target, TestCase
from core import probes
from . import register

NIST = "NIST SP 800-53"
ETSI = "ETSI TS 133-501"
TGPP = "3GPP TS 33.501"


def _c(framework: str, control: str, title: str) -> ControlRef:
    return ControlRef(framework, control, title)


# T2 --------------------------------------------------------------------------
def _nf_port_scan(t: Target) -> Finding:
    ports = list(probes.FIVE_G_PORTS)
    results = [probes.scan_port(t, p) for p in ports]
    open_ports = [r for r in results if r.open]
    evidence = "\n".join(
        f"  {r.port:>5}/tcp  {r.service} — "
        f"{'OPEN' if r.open else 'closed'}"
        f"{(' :: ' + r.detail) if r.detail else ''}"
        for r in results
    )
    if not t.is_mock and probes.nmap_available():
        evidence += "\n\n[nmap]\n" + probes.nmap_scan(t.host, ports)
    status = Status.FAIL if len(open_ports) > 2 else Status.WARN
    return Finding(
        test_id="tc_nf_port_scan",
        title="5G NF service enumeration",
        status=status,
        severity=Severity.MEDIUM,
        evidence=f"{len(open_ports)} of {len(ports)} 5G ports reachable "
                 f"from attacker position.\n{evidence}",
        remediation="Restrict NF exposure with NetworkPolicies; only the "
                    "required reference points should be reachable per segment.",
        controls=[_c(NIST, "RA-5", "Vulnerability Monitoring and Scanning"),
                  _c(NIST, "CM-7", "Least Functionality")],
    )


# T1 --------------------------------------------------------------------------
def _sbi_tls_exposure(t: Target) -> Finding:
    sbi = probes.scan_port(t, 7777)
    tls = probes.check_tls(t, 7777) if sbi.open else False
    if not sbi.open:
        status, sev = Status.SKIP, Severity.INFO
        ev = "SBI port 7777 not reachable."
    elif tls:
        status, sev = Status.PASS, Severity.INFO
        ev = "SBI is TLS-protected."
    else:
        status, sev = Status.FAIL, Severity.HIGH
        ev = ("SBI (HTTP/2, port 7777) is reachable WITHOUT TLS. "
              "Inter-NF control traffic is in cleartext and forgeable.")
    return Finding(
        test_id="tc_sbi_tls_exposure",
        title="Service Based Interface TLS exposure",
        status=status, severity=sev, evidence=ev,
        remediation="Enable TLS on all SBI endpoints (Open5GS tls config); "
                    "terminate mTLS between NFs.",
        controls=[_c(TGPP, "13.1", "Protection at the network layer / SBI TLS"),
                  _c(ETSI, "6.7", "Security of the Service Based Interface"),
                  _c(NIST, "SC-8", "Transmission Confidentiality and Integrity")],
    )


# T8 --------------------------------------------------------------------------
def _sbi_mtls(t: Target) -> Finding:
    sbi = probes.scan_port(t, 7777)
    tls = probes.check_tls(t, 7777) if sbi.open else False
    if not sbi.open:
        return Finding(
            "tc_sbi_mtls", "SBI mutual TLS / NF authentication",
            Status.SKIP, Severity.INFO, "SBI not reachable.", "",
            [_c(TGPP, "13.3", "Authentication/authorization between NFs")])
    status = Status.FAIL if not tls else Status.WARN
    sev = Severity.HIGH if not tls else Severity.MEDIUM
    ev = ("No TLS present, so NF-to-NF mutual authentication (mTLS/OAuth2) "
          "cannot be enforced — any host reaching the SBI can impersonate an NF."
          if not tls else
          "TLS present; verify OAuth2 token / client-cert enforcement manually.")
    return Finding(
        test_id="tc_sbi_mtls", title="SBI mutual TLS / NF authentication",
        status=status, severity=sev, evidence=ev,
        remediation="Enforce NF authentication via mTLS client certs and NRF "
                    "OAuth2 access tokens (3GPP 33.501 §13.3).",
        controls=[_c(TGPP, "13.3", "Authentication and authorization between NFs"),
                  _c(NIST, "IA-9", "Service Identification and Authentication")],
    )


# T3 --------------------------------------------------------------------------
def _ngap_exposure(t: Target) -> Finding:
    ngap = probes.scan_port(t, 38412)
    status = Status.FAIL if ngap.open else Status.PASS
    sev = Severity.HIGH if ngap.open else Severity.INFO
    ev = (f"N2/NGAP (SCTP 38412) reachable from attacker segment. {ngap.detail}"
          if ngap.open else "N2/NGAP not reachable from attacker segment.")
    return Finding(
        test_id="tc_ngap_exposure", title="N2/NGAP exposure to untrusted segment",
        status=status, severity=sev, evidence=ev,
        remediation="Isolate N2 to the RAN transport segment; apply IPsec on N2 "
                    "and firewall SCTP from all other segments.",
        controls=[_c(TGPP, "9", "Security for non-service-based interfaces (N2/N3)"),
                  _c(ETSI, "9.2", "Security of N2 interface"),
                  _c(NIST, "AC-4", "Information Flow Enforcement")],
    )


# T4 --------------------------------------------------------------------------
def _gtpu_injection(t: Target) -> Finding:
    n3 = probes.scan_port(t, 2152)
    status = Status.FAIL if n3.open else Status.PASS
    sev = Severity.HIGH if n3.open else Severity.INFO
    ev = (f"N3 GTP-U (2152) endpoint reachable; crafted GTP-U packets can be "
          f"delivered toward the UPF. {n3.detail}"
          if n3.open else "N3 GTP-U endpoint not reachable from attacker.")
    return Finding(
        test_id="tc_gtpu_injection", title="GTP-U injection reachability (N3)",
        status=status, severity=sev, evidence=ev,
        remediation="Apply source filtering / IPsec on N3; the UPF should only "
                    "accept GTP-U from provisioned gNB endpoints.",
        controls=[_c(TGPP, "9.3", "Trust boundary and UP security for N3"),
                  _c(ETSI, "9.3", "Security of N3 interface"),
                  _c(NIST, "SC-7", "Boundary Protection")],
    )


# T5 --------------------------------------------------------------------------
def _arp_mitm(t: Target) -> Finding:
    feasible = probes.arp_spoof_feasible(t)
    status = Status.FAIL if feasible else Status.PASS
    sev = Severity.HIGH if feasible else Severity.INFO
    ev = ("RAN<->core L2 segment is ARP-spoofable — an Ettercap on-path attack "
          "can intercept/relay N2/N3 traffic (no Dynamic ARP Inspection)."
          if feasible else "ARP MitM not feasible (DAI/static ARP present).")
    return Finding(
        test_id="tc_arp_mitm", title="RAN<->core on-path (ARP MitM) feasibility",
        status=status, severity=sev, evidence=ev,
        remediation="Enable Dynamic ARP Inspection / static ARP on the transport "
                    "switch; protect N2/N3 with IPsec so on-path capture is useless.",
        controls=[_c(ETSI, "5.1", "Security requirements on the gNB"),
                  _c(NIST, "SC-8", "Transmission Confidentiality and Integrity"),
                  _c(NIST, "SC-7", "Boundary Protection")],
    )


# T7 --------------------------------------------------------------------------
def _db_exposure(t: Target) -> Finding:
    db = probes.scan_port(t, 27017)
    status = Status.FAIL if db.open else Status.PASS
    sev = Severity.CRITICAL if db.open else Severity.INFO
    ev = (f"Open5GS subscriber DB (MongoDB 27017) reachable. {db.detail} "
          f"Subscriber K/OPc keys may be readable/writable."
          if db.open else "Subscriber DB not reachable from attacker segment.")
    return Finding(
        test_id="tc_db_exposure", title="Subscriber database exposure",
        status=status, severity=sev, evidence=ev,
        remediation="Bind MongoDB to localhost, require auth, and never expose "
                    "27017 outside the control-plane node.",
        controls=[_c(NIST, "AC-3", "Access Enforcement"),
                  _c(NIST, "SC-7", "Boundary Protection")],
    )


# T6 --------------------------------------------------------------------------
def _default_subscriber(t: Target) -> Finding:
    webui = probes.scan_port(t, 3000)
    has_default = t.is_mock and webui.open
    if not webui.open:
        status, sev, ev = Status.SKIP, Severity.INFO, "WebUI not reachable."
    elif has_default:
        status, sev = Status.FAIL, Severity.HIGH
        ev = ("Open5GS WebUI reachable with default admin/1423 credentials — "
              "attacker can provision/modify subscribers (IMSI, K, OPc).")
    else:
        status, sev = Status.WARN, Severity.MEDIUM
        ev = "WebUI reachable; verify default credentials were changed."
    return Finding(
        test_id="tc_default_subscriber",
        title="Default subscriber-management credentials",
        status=status, severity=sev, evidence=ev,
        remediation="Change default WebUI/admin credentials; restrict WebUI to "
                    "an admin VLAN; provision strong K/OPc per subscriber.",
        controls=[_c(TGPP, "6", "Security procedures for AKA / subscriber auth"),
                  _c(NIST, "IA-5", "Authenticator Management")],
    )


# Register all -----------------------------------------------------------------
for _id, _title, _fn in [
    ("tc_nf_port_scan",       "5G NF service enumeration",                 _nf_port_scan),
    ("tc_sbi_tls_exposure",   "SBI TLS exposure",                          _sbi_tls_exposure),
    ("tc_sbi_mtls",           "SBI mutual TLS / NF authentication",        _sbi_mtls),
    ("tc_ngap_exposure",      "N2/NGAP exposure",                          _ngap_exposure),
    ("tc_gtpu_injection",     "GTP-U injection reachability (N3)",         _gtpu_injection),
    ("tc_arp_mitm",           "RAN<->core on-path (ARP MitM) feasibility", _arp_mitm),
    ("tc_db_exposure",        "Subscriber database exposure",              _db_exposure),
    ("tc_default_subscriber", "Default subscriber-mgmt credentials",       _default_subscriber),
]:
    register(TestCase(_id, _title, _fn))
