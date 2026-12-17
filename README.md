# Windows Security Audits

Read-only PowerShell scripts for Windows security patch and component inventory, maintained by LaChateau Holdings LLC.

## Available audits

- [December 2026 HTTP/IIS audits](scripts/2026/IIS-Vulnerabilities/README.md)

## Requirements

Windows PowerShell 5.1, native OS architecture, and administrative privileges (SYSTEM recommended for RMM execution). Review scripts before running and test on representative endpoints.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Configured checks passed or component not applicable |
| 1 | Patch or reboot review required |
| 2 | Incomplete or unsupported assessment |

These scripts do not install updates, change configuration, perform exploit probes, or establish whether a system has been compromised. Results are preliminary and must be checked against vendor advisories. Patch thresholds have not been independently validated for this publication.

See [CHANGELOG.md](CHANGELOG.md) and [LICENSE](LICENSE).
