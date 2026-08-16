#!/usr/bin/env bash
# Nmap sweep of the 5G reference-point ports for a given host.
set -euo pipefail
HOST="${1:?usage: nmap_5g_scan.sh <host>}"
PORTS="7777,38412,2152,27017,3000"
echo "[*] Scanning 5G surface on ${HOST} (ports ${PORTS})"
nmap -Pn -sT -sV -p "${PORTS}" "${HOST}"
