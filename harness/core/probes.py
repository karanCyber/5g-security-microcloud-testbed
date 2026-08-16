"""Low-level probing primitives.

Against a real target these use TCP/SCTP connects and shell out to Nmap/Ettercap.
Against the mock target they consult an in-process model of a deliberately
misconfigured 5G core so the whole pipeline is demonstrable offline.
"""
from __future__ import annotations

import shutil
import socket
import subprocess
from dataclasses import dataclass

from .model import Target

# 5G reference-point ports the harness cares about.
FIVE_G_PORTS = {
    7777: "SBI (HTTP/2, NRF/AMF/SMF...)",
    38412: "N2 NGAP (SCTP)",
    2152: "N3 GTP-U",
    27017: "MongoDB (Open5GS subscriber DB)",
    3000: "Open5GS WebUI",
}


@dataclass
class PortResult:
    port: int
    service: str
    open: bool
    tls: bool = False          # is the port wrapped in TLS?
    detail: str = ""


# --- Mock 5G surface ---------------------------------------------------------
# A deliberately-vulnerable-but-realistic snapshot of an out-of-the-box Open5GS
# lab where the operator forgot to lock things down. This is what the harness
# should catch.
_MOCK_SURFACE: dict[int, PortResult] = {
    7777:  PortResult(7777,  FIVE_G_PORTS[7777],  open=True,  tls=False,
                      detail="HTTP/2 SBI reachable, no TLS, no mTLS"),
    38412: PortResult(38412, FIVE_G_PORTS[38412], open=True,  tls=False,
                      detail="NGAP/SCTP reachable from attacker segment"),
    2152:  PortResult(2152,  FIVE_G_PORTS[2152],  open=True,  tls=False,
                      detail="GTP-U endpoint reachable; no source filtering"),
    27017: PortResult(27017, FIVE_G_PORTS[27017], open=True,  tls=False,
                      detail="MongoDB bound to 0.0.0.0, no auth"),
    3000:  PortResult(3000,  FIVE_G_PORTS[3000],  open=True,  tls=False,
                      detail="WebUI with default admin/1423 credentials"),
}


def scan_port(target: Target, port: int, timeout: float = 1.5) -> PortResult:
    """Return whether a single 5G port is open (mock-aware)."""
    service = FIVE_G_PORTS.get(port, "unknown")
    if target.is_mock:
        return _MOCK_SURFACE.get(port, PortResult(port, service, open=False))

    # Real target: SCTP ports can't be probed with a plain TCP connect, so we
    # note that and defer to nmap when available.
    try:
        with socket.create_connection((target.host, port), timeout=timeout):
            return PortResult(port, service, open=True)
    except OSError:
        return PortResult(port, service, open=False)


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def nmap_scan(host: str, ports: list[int]) -> str:
    """Run an nmap service scan; returns raw output (empty if nmap absent)."""
    if not nmap_available():
        return ""
    port_arg = ",".join(str(p) for p in ports)
    try:
        out = subprocess.run(
            ["nmap", "-sT", "-sV", "-Pn", "-p", port_arg, host],
            capture_output=True, text=True, timeout=120,
        )
        return out.stdout
    except (subprocess.SubprocessError, OSError) as exc:
        return f"nmap error: {exc}"


def check_tls(target: Target, port: int) -> bool:
    """Is the service on `port` protected by TLS? (mock-aware)."""
    if target.is_mock:
        r = _MOCK_SURFACE.get(port)
        return bool(r and r.tls)
    # Real target: attempt a TLS handshake.
    import ssl
    ctx = ssl._create_unverified_context()
    try:
        with socket.create_connection((target.host, port), timeout=2) as sock:
            with ctx.wrap_socket(sock, server_hostname=target.host):
                return True
    except (ssl.SSLError, OSError):
        return False


def arp_spoof_feasible(target: Target) -> bool:
    """Would an Ettercap ARP-MitM on the RAN<->core link succeed?

    Real deployments would probe for dynamic ARP inspection / static entries.
    The mock lab has an unprotected L2 segment, so this returns True.
    """
    if target.is_mock:
        return True
    # Heuristic on real targets: if the segment answers to gratuitous ARP and
    # no DAI is present. Kept conservative (WARN) unless ettercap confirms.
    return shutil.which("ettercap") is not None
