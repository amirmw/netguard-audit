# NetGuard Audit

Zero-dependency defensive security posture auditor written in pure Python (`3.9+`). Built for continuous CI/CD verification and authorized pre-deployment hardening checks.

## Capabilities

- **TLS Protocol & Certificate Expiry Inspection:** Confirms active `TLS 1.2` / `TLS 1.3` negotiation and remaining certificate lifetime.
- **HTTP Security Header Scoring:** Audits `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **Unintended Exposure Probes:** Flags accidentally public configuration endpoints (`/.env`, `/.git/HEAD`, `/server-status`) on authorized hosts.
- **CI/CD Gate Mode:** Emits JSON or fails builds cleanly when `--min-score` falls below policy thresholds.

## Quick Start

```bash
git clone https://github.com/amirmw/netguard-audit.git
cd netguard-audit

# Run against an authorized target
python -m netguard_audit.cli https://amirhosseinshirmohammadi.ir

# Enforce minimum score inside CI pipelines
python -m netguard_audit.cli https://example.com --min-score 80 --json
```

## Run Tests

```bash
python -m unittest discover -s tests -v
```

> **Authorized Use Notice:** Designed strictly for defensive verification of domains and infrastructure you own or have explicit written authorization to audit.

---

Authored by [**Amirhossein Shirmohammadi**](https://amirhosseinshirmohammadi.ir)
