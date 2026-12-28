# Lenovo System Update security audit

Local assessment and opt-in remediation for legacy Lenovo System Update in response to [Lenovo Security Advisory LEN-232748](https://support.lenovo.com/us/en/product_security/ps500891). Lenovo identifies both vulnerabilities below as local privilege-escalation risks and recommends removing the unsupported application and migrating to Lenovo Commercial Vantage.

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


## Removal and cleanup (v1.0.0)

[Download the separate remediation script](NinjaOne-LenovoSystemUpdate-Remediation.ps1). This script is **read-only by default**. It does not deploy Commercial Vantage or change its policies.

| Purpose | Parameters |
| --- | --- |
| Preview | None, or `-Remove -WhatIf` |
| Authorize removal and empty-directory cleanup | `-Remove` |
| Authorize a known-good uninstaller with independently verified SHA-256 | `-Remove -ApprovedUninstallerSha256 <64-character-hash>` |

Run in an elevated native-architecture Windows PowerShell 5.1 process or as SYSTEM in NinjaOne. Suggested timeout: 10 minutes; do not interrupt an active uninstall. For NinjaOne, use a separate on-demand remediation action with the `-Remove` parameter, not a scheduled detection condition.

The script accepts the observed legacy `TVSU_is1` registration, requires a recognized Lenovo publisher and installation path under Program Files, and checks the uninstaller's Authenticode signature or explicitly approved SHA-256 before execution. It uses Lenovo's [documented silent uninstall commands](https://docs.lenovocdrt.com/guides/sus/su_dg/su_dg_ch2/), plus Inno Setup's message suppression option: `unins000.exe /VERYSILENT /NORESTART /SUPPRESSMSGBOXES`. It does not execute registry-supplied arguments, forcibly stop services, or initiate a restart itself.

After the uninstall, the script rechecks registration, services, executables, and known installation folders. It removes only empty recognized legacy directories when no other evidence remains. It will not delete nonempty directories, orphaned services, unknown or custom uninstallers, or shared Lenovo components. Unexpected or leftover evidence is reported for manual review. Neither a valid signature nor a hash alone proves the safety of every uninstaller dependency; review provenance before deployment.

| Exit | Meaning |
| --- | --- |
| 0 | No legacy System Update evidence remains |
| 1 | Residual components, incomplete assessment, or reboot reported |
| 2 | Legacy installation/executable remains, or removal was blocked/failed |

The initial remediation release has passed a preliminary preview and removal test on one Windows endpoint. Preview first, verify the signer and path, run on a single approved test endpoint, and rerun the separate detection audit afterward. Do not approve SHA-256 values solely because the script printed them.

## Commercial Vantage deployment (v1.0.2)

[Deployment script](NinjaOne-LenovoCommercialVantage-Deploy.ps1) — read-only by default; pass `-Deploy` to authorize installation. Run as SYSTEM using native 64-bit Windows PowerShell on a supported Windows 11 x64 Lenovo PC. Other hardware is skipped or reported for review. The script does not remove legacy software; run the separate removal and audit scripts first.

| Mode | NinjaOne parameters | Behavior |
| --- | --- | --- |
| Domain | `-Deploy -PolicyMode Domain` | Requires AD domain membership and checks effective machine policy values; no direct registry writes. |
| Local | `-Deploy -PolicyMode Local -AcceptEula` | For non-domain-joined endpoints; writes the four DWORDs before installation. |
| InstallOnly | `-Deploy -PolicyMode InstallOnly` | Skips policy configuration and policy enforcement. Default Vantage update and EULA behavior may apply. |

For temporary testing on a clean AD-joined endpoint before applying a Commercial Vantage GPO, explicitly use `-Deploy -PolicyMode Local -AcceptEula -AllowLocalOnDomainTest`. This limited override requires all four policy values to be absent and no existing Vantage components or local test marker; optional SUHelper installation is blocked in this mode. It records a local cleanup marker before writing policies. Clean up the temporary suite and values before linking or applying the Vantage GPO. Do not use this lab mode on production endpoints.

Omit `-Deploy` (or add `-WhatIf`) to preview. Use `-RefreshGroupPolicy` only in Domain mode to request a computer-policy refresh before verification; this can also apply other configured GPO changes. Registry checks establish effective values, not which GPO supplied them. In Local mode, `-AcceptEula` explicitly authorizes the EULA and privacy-prompt suppression policy; administrators must review Lenovo's license terms before downloading or deploying. Local policy changes persist if installation fails or after uninstalling Commercial Vantage. Use a managed firmware and driver update process when disabling automatic updates.

The ADMX/ADML files in the pinned package were inspected and confirm these machine-wide REG_DWORD values under `HKLM\SOFTWARE\Policies\Lenovo\Commercial Vantage`:

| GPO setting | State | Value | Data |
| --- | --- | --- | --- |
| Accept EULA automatically | Enabled | AcceptEULAAutomatically | 1 |
| Auto update | Disabled | AutoUpdateEnabled | 0 |
| Turn off Run-Once task | Enabled | RunOnce | 1 |
| Turn off Dock auto update | Enabled | AutoUpdateDock | 1 |

Company-name branding and toast-message policies are intentionally outside the required baseline and are not written or enforced by the deployment script.

The script uses Lenovo's [documented command](https://docs.lenovocdrt.com/guides/lcv/deployment/) `VantageInstaller.exe Install -Vantage`. Add `-IncludeSUHelper` to request the optional `-SuHelper` component. The ZIP is downloaded from Lenovo or supplied via `-PackagePath`. The initial pinned package is version 20.2608.19.0 ([Lenovo ZIP](https://download.lenovo.com/pccbbs/thinkvantage_en/metroapps/Vantage/LenovoCommercialVantage_20.2608.19.0.20261111092115.zip)), 824,440,449 bytes, SHA-256:

`35071E987A95D4CE5E188AB5E841F7414CA745C8707A3A64FA4E02CECA7F63D5`

This hash was computed from the downloaded vendor-hosted ZIP; it is not represented as a Lenovo-published checksum. Both template files, the ZIP layout and MSIX bundle identity/version were checked. On Windows, the script checks the ZIP hash and archive paths, bundle manifest identity/version, and Lenovo Authenticode signature before running the installer. Alternative releases require `-TargetVersion`, an independently verified `-ExpectedSha256` and the alternate `-PackageUrl` or `-PackagePath`; the URL must use HTTPS on download.lenovo.com. No vendor binaries are redistributed.

Suggested initial NinjaOne timeout: 45 minutes (2700 seconds), given the 786 MiB download and installer work. The script checks for the provisioned Commercial Vantage AppX identity, registered versions where present, Vantage service binary, add-ins directory and requested SU Helper executable, and does not reinstall when the configured indicators are already satisfied. It does not test every user profile, update scan, service health or every add-in. It does not initiate reboots, automatically roll back, or remove incompatible consumer or Lite installations. A preliminary Local-mode installation using the explicit clean domain lab override and SYSTEM-context signature validation passed on one Lenovo Windows 11 x64 endpoint. The test-only cleanup also passed on that endpoint. A subsequent Domain-mode deployment with GPO-delivered settings also passed on the same endpoint. A repeat Domain-mode run returned `ALREADY_READY` without reinstalling or downloading the package. An InstallOnly run also successfully restored missing service and add-ins on the same endpoint while the target app was already registered and provisioned. A clean InstallOnly deployment without effective policies, standard standalone Local mode and broader endpoint validation remain pending.

| Exit | Meaning |
| --- | --- |
| 0 | Already ready, deployed with configured checks satisfied, or non-Lenovo skipped |
| 1 | Preview indicates work required, policy blocked, legacy installation present, reboot reported, or verification review required |
| 2 | Deployment error or validation rejected |

## Test results

### Commercial Vantage v1.0.2

On December 27, 2026, the clean AD-joined lab override successfully downloaded and validated the pinned archive, matched the bundle identity and version, verified a valid Lenovo Authenticode signature, and applied all four DWORDs before installation. The vendor installer returned 0; registered and provisioned application versions matched 20.2608.19.0, the Vantage service was running with its binary present, and the add-ins directory was present. All four policy values remained compliant after installation. The deployment returned `DEPLOYED` (exit 0) with no reboot reported. Optional SU Helper was not requested. Interactive launch also confirmed that no EULA prompt appeared and the application indicated automatic updates were disabled by the IT administrator. First-launch scan and dock-update behavior have not been independently verified in the UI. The [test-only cleanup helper](Test/NinjaOne-LenovoCommercialVantage-TestCleanup.ps1) subsequently passed on the same endpoint: verified archive hash and Lenovo signature, vendor uninstaller exit 0, no registered or provisioned Commercial Vantage package, service, or add-ins detected afterward, and all four temporary DWORDs and the dedicated local test marker cleared. Cleanup returned `CLEAN` (exit 0). A subsequent Domain-mode test on December 27, 2026, used `-Deploy -PolicyMode Domain` after the lab cleanup and successful Group Policy processing. All four effective REG_DWORD policies matched the required baseline before and after installation. The pinned archive hash and bundle identity/version matched, the Lenovo installer signature was valid, and `VantageInstaller.exe Install -Vantage` returned 0. Registered and provisioned versions were 20.2608.19.0, the service was running with its binary present, and the add-ins directory was present. The script returned `DEPLOYED` (exit 0) with no reboot reported. No optional SU Helper, consumer app, or Lite flag was detected. Repeating `-Deploy -PolicyMode Domain` on the same endpoint returned `ALREADY_READY` (exit 0), with the installed and provisioned version, running service, add-ins and all four effective policy values verified. No download or installation was needed and no reboot was reported. This validates repeat-run idempotence for the tested compliant Domain-mode installation. Interactive first-launch verification for the Domain-mode installation and additional endpoint coverage remain pending.

An InstallOnly-mode test using `-Deploy -PolicyMode InstallOnly` started with registered and provisioned Commercial Vantage 20.2608.19.0 but no Vantage service, service binary or add-ins directory. The script correctly identified the incomplete suite rather than returning `ALREADY_READY`, downloaded and validated the pinned package, verified the Lenovo signature, and ran the vendor installer. Installer exit 0 was followed by verification of the matching registered/provisioned versions, running service with its binary present, and add-ins directory. The deployment returned `DEPLOYED` (exit 0), with no reboot reported. No policy compliance checks were printed in InstallOnly mode. This validates recovery of the observed incomplete installation; it does not establish a clean InstallOnly installation without existing effective policies, or independently establish that registry values were unchanged.

### System Update audit and remediation v1.0.0

A preliminary NinjaOne endpoint test on December 27, 2026, successfully detected an installed Lenovo System Update version 5.08.03.59, including the 32-bit uninstall registration (`TVSU_is1`), the running `SUService` service, and the expected application executables. The audit returned `REMOVAL_REQUIRED` (exit 2) with zero reported audit errors. The registered quiet uninstall command was captured but not executed.

A second NinjaOne endpoint test on a non-Lenovo Windows workstation with no evidence of Lenovo System Update returned `NOT_INSTALLED` (exit 0), with zero installations, files, services, directories and audit errors. This confirms that the detection is not restricted to Lenovo hardware and that the tested clean endpoint passed.

The remediation script was successfully tested through NinjaOne on the same Lenovo endpoint. Preview identified the registered uninstaller and a valid Lenovo Authenticode signature. Authorized removal with `-Remove` returned an uninstaller exit code of 0 and the final status `REMOVED` (exit 0), with no legacy registration, executables, services or known directories detected by the remediation script and no reported reboot requirement. An independent rerun of the separate v1.0.0 detection audit on the same endpoint also passed: `NOT_INSTALLED` (exit 0), with zero registered installations, files, services, directories, and audit errors. This completes the initial detection-to-removal-to-verification workflow on that endpoint.

Known reporting issue: an installation directory listed both with and without a trailing backslash can be counted twice along with its executables. Versions formatted with commas and periods may also appear separately in the summary. Neither issue changed the observed removal decision. Residual-only, Commercial Vantage-only, and additional endpoint test cases remain pending.
