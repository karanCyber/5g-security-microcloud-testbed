# Security Harness

Python/Bash test harness that probes a 5G core's exposed surface and maps every
finding to NIST SP 800-53 / ETSI TS 133-501 / 3GPP TS 33.501.

## Run against the mock core (no infra)

```bash
python -m pip install -r requirements.txt
python -m core.runner --target mock --suite baseline --report out/report.html
```

## Run against a real deployment

```bash
python -m core.runner --target 10.10.0.10 --suite full --report out/report.html
```

Optional native tools used when present on PATH: `nmap` (service scan),
`ettercap` (ARP MitM feasibility). The harness degrades gracefully without them.

## Layout

```
core/        engine: model, probes, report, runner (CLI)
testcases/   registered test cases (tc_*)
mappings/    controls.yaml (framework catalog) + suite.yaml
scripts/     Bash wrappers for nmap/ettercap workflows
out/         generated report.html / results.json / junit.xml
```

## Artifacts produced

| File | Purpose |
|------|---------|
| `out/report.html` | Human-readable, control-mapped report |
| `out/report.json` | Machine-readable results (dashboard consumes this) |
| `out/junit.xml`   | CI gating (non-zero exit on FAIL) |
