# Lenovo System Update security audit

Read-only local assessment for legacy Lenovo System Update in response to [Lenovo Security Advisory LEN-232748](https://support.lenovo.com/us/en/product_security/ps500891). Lenovo identifies both vulnerabilities below as local privilege-escalation risks and recommends removing the unsupported application and migrating to Lenovo Commercial Vantage.

| Script | Related CVEs | Checks |
| --- | --- | --- |
| [Lenovo System Update](NinjaOne-LenovoSystemUpdate-Audit.ps1) | [CVE-2026-77882](https://nvd.nist.gov/vuln/detail/CVE-2026-77882), [CVE-2026-77873](https://nvd.nist.gov/vuln/detail/CVE-2026-77873) | Machine-wide uninstall registry entries, known installation directories, executables and Windows services |

Lenovo System Update reached end of support on October 31, 2026. The audit uses a removal-based compliance baseline rather than attempting to establish whether an installed version is exploitable. Commercial Vantage does not need to be installed to pass the audit.

## Usage

Run locally in an elevated native-architecture Windows PowerShell 5.1 session, or through an RMM as SYSTEM. Review the source before running. No parameters are required. Use a separate PowerShell process when running interactively because the script returns an exit code.

The audit reports registered application and executable versions, installation paths, uninstall commands, detected services, hardware context and audit errors. It does not execute uninstall commands or modify the endpoint.

### NinjaOne configuration

- Name: Lenovo System Update Security Audit.
- Language: PowerShell; operating system: Windows.
- Run as SYSTEM using native architecture; no parameters.
- Suggested frequency: every 24 hours; timeout: 2 minutes.
- Alert when result code is not equal to 0; leave output matching blank.
- Configure notification for result code 2 when prioritizing removal.

| Exit | Status | Interpretation |
| --- | --- | --- |
| 0 | NOT_INSTALLED | No Lenovo System Update evidence found by the configured checks |
| 1 | REVIEW_REQUIRED | Residual services/directories or incomplete assessment; investigate manually |
| 2 | REMOVAL_REQUIRED | Registered installation or known executable detected; removal baseline not met |

These exit codes are specific to the Lenovo audit; their meanings differ from those of the HTTP/IIS audits. NinjaOne may label nonzero results as failures even when the script ran successfully and detected a noncompliant endpoint.

## Remediation and limitations

Consult Lenovo's [security advisory](https://support.lenovo.com/us/en/product_security/ps500891) and [Commercial Vantage documentation](https://support.lenovo.com/us/en/solutions/hf003321). Remove legacy System Update using the approved uninstall process, migrate to Commercial Vantage where appropriate, and rerun the audit. Ensure driver and firmware updates remain managed after migration.

The script assesses machine-wide registration, known directories, selected executables and services. It does not exhaustively search user profiles, custom locations or all disks, test exploitation, detect compromise, install Commercial Vantage or verify its configuration. An exit code of 0 is not a guarantee of security. Review the reported uninstall command before using it in any separate remediation process.

## v1.0.0 test results

A preliminary NinjaOne endpoint test on December 27, 2026, successfully detected an installed Lenovo System Update version 5.08.03.59, including the 32-bit uninstall registration (`TVSU_is1`), the running `SUService` service, and the expected application executables. The audit returned `REMOVAL_REQUIRED` (exit 2) with zero reported audit errors. The registered quiet uninstall command was captured but not executed.

A second NinjaOne endpoint test on a non-Lenovo Windows workstation with no evidence of Lenovo System Update returned `NOT_INSTALLED` (exit 0), with zero installations, files, services, directories and audit errors. This confirms that the detection is not restricted to Lenovo hardware and that the tested clean endpoint passed.

Known reporting issue: an installation directory listed both with and without a trailing backslash can be counted twice along with its executables. Versions formatted with commas and periods may also appear separately in the summary. Neither issue changed the observed removal decision. Clean Lenovo endpoint, post-removal, residual-only and Commercial Vantage-only test cases remain pending.
