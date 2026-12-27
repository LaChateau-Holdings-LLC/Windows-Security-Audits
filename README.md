# Windows Security Audits

Read-only PowerShell audits for Windows security patch and component inventory, with separate opt-in remediation scripts, maintained by LaChateau Holdings LLC.

## Available audits

- [December 2026 HTTP/IIS audits](scripts/2026/IIS-Vulnerabilities/README.md)
- [Lenovo System Update audit (CVE-2026-77882 and CVE-2026-77873)](scripts/2026/Lenovo-System-Update/README.md) — v1.0.0, initial detection test passed; additional endpoint tests pending.

- [Lenovo System Update removal and cleanup](scripts/2026/Lenovo-System-Update/NinjaOne-LenovoSystemUpdate-Remediation.ps1) — v1.0.0, read-only by default; use `-Remove` for authorized remediation; initial preview and removal tested successfully on one Lenovo endpoint.

- [Lenovo Commercial Vantage enterprise deployment](scripts/2026/Lenovo-System-Update/NinjaOne-LenovoCommercialVantage-Deploy.ps1) — opt-in Domain, Local and InstallOnly modes; pinned enterprise package; initial Local-mode clean lab deployment passed; additional modes pending.

## Requirements

Windows PowerShell 5.1, native OS architecture, and administrative privileges (SYSTEM recommended for RMM execution). Review scripts before running and test on representative endpoints.

## HTTP/IIS exit codes

| Code | Meaning |
| --- | --- |
| 0 | Configured checks passed or component not applicable |
| 1 | Patch or reboot review required |
| 2 | Incomplete or unsupported assessment |

## Lenovo System Update exit codes

| Code | Meaning |
| --- | --- |
| 0 | No System Update evidence found |
| 1 | Residual components or incomplete audit; review required |
| 2 | System Update registered installation or executable detected; removal required |

The Lenovo audit implements a removal-based baseline in response to [Lenovo advisory LEN-232748](https://support.lenovo.com/us/en/product_security/ps500891), not a version-specific exploitability test. Commercial Vantage is not required for a passing result. Run as SYSTEM with no parameters; alert on any nonzero exit code.

## Limitations

Audit scripts do not install updates, change configuration, perform exploit probes, or establish whether a system has been compromised. Separate remediation scripts may change endpoints only when explicitly authorized; consult their documentation before running. Results are preliminary and must be checked against vendor advisories. Patch thresholds have not been independently validated for this publication.

See [CHANGELOG.md](CHANGELOG.md) and [LICENSE](LICENSE).
