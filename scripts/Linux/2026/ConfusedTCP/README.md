# ConfusedTCP — CVE-2026-157840

The Linux kernel vulnerability involves handling ICMP errors on IPv6 sockets that are not used for IPv4. This audit compares local kernel evidence with distribution-specific vulnerability data; it does not attempt exploitation.

## Script

[NinjaOne-CVE-2026-157840-Audit.sh](NinjaOne-CVE-2026-157840-Audit.sh) (v1.1.0). Run under Bash with Python 3, preferably as root. The script is read-only and does not invoke package updates, install packages, switch kernel tracks, remove older kernels or initiate reboots.

```bash
bash NinjaOne-CVE-2026-157840-Audit.sh
# Optional: use embedded, dated vendor snapshots instead of HTTPS lookups
bash NinjaOne-CVE-2026-157840-Audit.sh --offline
```

## Distribution handling

| Distribution | Evidence and limitations |
| --- | --- |
| Ubuntu | Canonical OSV data for matching release/source package; limited dated fallback where applicable. |
| Debian | Debian Security Tracker for native Debian 12/bookworm and 13/trixie kernel tracks; dated fallback rules have limited confidence when live retrieval fails. |
| Proxmox VE | Identifies PVE using distribution, package and kernel evidence; inventories PVE kernels and repository candidates but returns manual review until a Proxmox-specific fix is verified. Debian patch versions are not applied to PVE kernels. |
| Other distributions / foreign kernels / containers | Manual review; the script does not guess fixed versions from upstream kernel numbers. |

The audit evaluates the currently booted kernel separately from installed kernel images. A general OS reboot marker is informational and is not evidence a CVE fix is installed or active. A compatible fixed bootable image does not establish which kernel the boot loader will select. Livepatch coverage is not verified. A retained affected or unknown kernel requires review even when the running kernel is fixed. Snapshot rules are dated 2027-01-01; prefer live vendor data and investigate failed fetches. Repository candidates reflect the local APT cache, not necessarily the newest upstream release.

## NinjaOne monitoring

Create two Script Result Conditions using the same audit, run daily (24 hours), with a 5-minute timeout. Do not require specific output text.

| Condition | Result code | Severity | Health | Action |
| --- | --- | --- | --- | --- |
| ConfusedTCP — Vulnerable | Equal to 2 | Critical / High priority | Unhealthy | Notify technicians; create security alert |
| ConfusedTCP — Needs Attention | Equal to 1 | Warning / Normal priority | Needs attention | Notify technicians; review or schedule approved reboot |

For both, reset when the condition is no longer met. Exit 0 indicates verified fixed based on the available evidence and inventory. Exit 1 includes unknown/unverified states and a fixed kernel awaiting reboot. Exit 2 means the running kernel is verified affected with no compatible fixed bootable image identified as installed. NinjaOne may present nonzero findings as a failed action even when the audit executed correctly. Handle actual execution errors or absent audit output separately. No automatic remediation or reboot automation is attached; use approved vendor-supported patching and maintenance windows.

## Initial observed results — 2027-01-01

Operator-supplied NinjaOne outputs from three anonymized endpoints:

| Platform | Running kernel | Installed/candidate evidence | Result |
| --- | --- | --- | --- |
| Ubuntu 24.04 LTS | 6.8.0-155-generic | 6.8.0-163-generic installed and affected in the observed feed | `VULNERABLE_NO_VERIFIED_FIX_INSTALLED` (2) |
| Debian 13 | 6.12.118+deb13-amd64 | 6.12.123+deb13-amd64 verified fixed and bootable | `FIXED_KERNEL_INSTALLED_REBOOT_REQUIRED` (1) |
| Proxmox VE 9.3.1 | 7.0.12-1-pve | 7.0.14-37 candidate; PVE fix status unverified | `PROXMOX_VENDOR_FIX_REVIEW_REQUIRED` (1) |

These are historical observations, not promises of current vendor status or comprehensive test coverage. Repeat after patching/reboot and consult current vendor advisories. Do not install an unsupported kernel solely to obtain a passing result.

## References

- [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-157840)
- [Ubuntu security status](https://ubuntu.com/security/CVE-2026-157840)
- [Canonical OSV data](https://github.com/canonical/ubuntu-security-notices)
- [Debian Security Tracker](https://security-tracker.debian.org/tracker/CVE-2026-157840)
- [Proxmox VE package repositories](https://pve.proxmox.com/wiki/Package_Repositories) (kernel/vendor context, not a CVE fix statement)
