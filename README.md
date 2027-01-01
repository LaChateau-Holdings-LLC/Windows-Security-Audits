# Security Audits

Vendor-aware security audits for Windows and Linux, with separate opt-in remediation and deployment scripts, maintained by LaChateau Holdings LLC.

## Windows audits

- [December 2026 HTTP/IIS audits](scripts/Windows/2026/IIS-Vulnerabilities/README.md)
- [Lenovo System Update audit (CVE-2026-77882 and CVE-2026-77873)](scripts/Windows/2026/Lenovo-System-Update/README.md) — v1.0.0, initial detection test passed; additional endpoint tests pending.

- [Lenovo System Update removal and cleanup](scripts/Windows/2026/Lenovo-System-Update/NinjaOne-LenovoSystemUpdate-Remediation.ps1) — v1.0.0, read-only by default; use `-Remove` for authorized remediation; initial preview and removal tested successfully on one Lenovo endpoint.

- [Lenovo Commercial Vantage enterprise deployment](scripts/Windows/2026/Lenovo-System-Update/NinjaOne-LenovoCommercialVantage-Deploy.ps1) — opt-in Domain, Local and InstallOnly modes; pinned enterprise package; initial Local-mode clean lab deployment passed; additional modes pending.

## Linux audits

- [ConfusedTCP (CVE-2026-157840) audit](scripts/Linux/2026/ConfusedTCP/README.md) — v1.1.0, initial Ubuntu, Debian and Proxmox VE live audits observed; read-only.

## Repository layout

Scripts are grouped by operating system, year and vulnerability or vendor advisory. Each script includes a synopsis, description, author, notes and relevant references. Existing Windows scripts moved from `scripts/2026/` to `scripts/Windows/2026/`; update any direct raw-file or automation references to the new paths.

## Requirements

- Windows: native Windows PowerShell 5.1 and administrative privileges (SYSTEM recommended for RMM execution).
- Linux: Bash, Python 3, the applicable distribution's package tools, and normally root for complete inventory. The ConfusedTCP audit uses HTTPS vendor lookups by default.

Review scripts before running and test on representative endpoints.

## Exit codes and monitoring

Exit-code semantics are script-specific: do not apply Lenovo or Linux severity mappings to the existing HTTP/IIS scripts without changing their logic and retesting.

### HTTP/IIS exit codes

| Code | Meaning |
| --- | --- |
| 0 | Configured checks passed or component not applicable |
| 1 | Patch or reboot review required |
| 2 | Incomplete or unsupported assessment |

### Lenovo System Update exit codes

| Code | Meaning |
| --- | --- |
| 0 | No System Update evidence found |
| 1 | Residual components or incomplete audit; review required |
| 2 | System Update registered installation or executable detected; removal required |

The Lenovo audit implements a removal-based baseline in response to [Lenovo advisory LEN-232748](https://support.lenovo.com/us/en/product_security/ps500891), not a version-specific exploitability test. Commercial Vantage is not required for a passing result. Run as SYSTEM with no parameters; alert on any nonzero exit code.

### Linux ConfusedTCP exit codes

| Code | Meaning |
| --- | --- |
| 0 | Running kernel verified fixed; no affected or unknown installed kernel identified within the inventory |
| 1 | Needs attention: fixed kernel installed but reboot required, retained affected/unknown kernel, unsupported platform or insufficient vendor evidence |
| 2 | Running kernel verified affected and no compatible fixed bootable kernel identified as installed |

See the [ConfusedTCP guide](scripts/Linux/2026/ConfusedTCP/README.md) for NinjaOne monitoring and limitations. A nonzero exit is an audit finding, not necessarily a script execution failure.

## Limitations

Audit scripts do not install updates, change configuration, perform exploit probes, or establish whether a system has been compromised. Separate remediation scripts may change endpoints only when explicitly authorized; consult their documentation before running. Results are preliminary and must be checked against vendor advisories. Existing Windows patch thresholds remain provisional. Consult the Linux audit guide for its vendor-feed and snapshot limitations.

See [CHANGELOG.md](CHANGELOG.md) and [LICENSE](LICENSE).
