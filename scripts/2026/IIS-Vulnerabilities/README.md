# December 2026 Windows HTTP/IIS audits

Preliminary local assessment scripts. CVE identifiers and patch floors below are those used by the scripts; verify applicability and fixed versions against the [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/) before relying on results.

| Script | Reported CVE | Checks |
| --- | --- | --- |
| [IIS2Bleed](NinjaOne-IIS2Bleed-Audit.ps1) | CVE-2026-145705 | HTTP.sys presence, OS build, servicing reboot flags |
| [NotNemesIIS](NinjaOne-NotNemesIIS-Audit.ps1) | CVE-2026-105519 | IIS service presence, OS build, servicing reboot flags; limited IIS Express check |
| [NemesIIS](NinjaOne-NemesIIS-Audit.ps1) | CVE-2026-142748 | IIS service, ASP.NET features, System.Web.dll file versions, servicing reboot flags |

## Usage

Run locally in an elevated native-architecture Windows PowerShell 5.1 session, or deploy through an RMM as SYSTEM. Review source first. Scripts exit the invoking PowerShell process, so use a separate process when running interactively.

### NinjaOne configuration

- Create one script condition per audit.
- Run as SYSTEM using native architecture.
- Suggested frequency: every 24 hours; timeout: 2 minutes.
- Alert when result code is not equal to 0; leave output matching blank.
- Configure error notification for result code 2.

| Exit | Interpretation |
| --- | --- |
| 0 | Configured checks passed or component not applicable |
| 1 | Patch/reboot review required |
| 2 | Assessment incomplete; investigate manually |

## Remediation and limitations

Consult the Microsoft Security Update Guide for applicable Windows cumulative updates and .NET Framework security updates. Install approved applicable updates, reboot when required, and rerun audits.

HTTP.sys can exist without IIS. Its presence does not prove network exposure. IIS service absence does not establish that every possible hosting scenario is safe. The scripts do not enumerate every HTTP listener, test protocol reachability, inspect all application configurations, or detect compromise. Reboot checks are limited to selected servicing registry indicators. Unmapped builds require manual review; configured version floors and applicability assumptions have not been independently validated. A passing result is not a guarantee of security.

The NemesIIS script references a [Bitdefender detection query](https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis/cve_2026_142748_nemesiis_vulnerable_iis_servers.sql) for version thresholds; verify that reference and its applicability independently.

## v1.1.0 limitations

See [PATCH-MATRIX.md](PATCH-MATRIX.md). Hotpatch channel detection is not implemented; ambiguous ranges return 2. Candidate thresholds are unvalidated and limited live testing is documented in [TEST-RESULTS.md](TEST-RESULTS.md).
