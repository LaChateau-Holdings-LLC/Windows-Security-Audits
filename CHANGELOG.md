# Changelog

## Repository consolidation — 2027-01-01

- Organize the existing Windows scripts and documentation under `scripts/Windows/2026/`; add `scripts/Linux/2026/ConfusedTCP/`.
- Publish ConfusedTCP audit v1.1.0 with vendor-specific Ubuntu, Debian and Proxmox inventory/reporting; no Linux remediation or cleanup published.
- Standardize script help (synopsis, description, author, notes, relevant links), contextual vulnerability descriptions and documented exit-code semantics; existing executable script logic and versions unchanged.
- Add Linux monitoring guidance and initial operator-supplied test observations. Update direct references to new script paths.

## Initial publication — 2026-12-16

- Added IIS2Bleed and NotNemesIIS OS build and reboot audits.
- Added NemesIIS System.Web.dll version and IIS component audit.
- Documented exit codes, RMM usage and assessment limitations.
- Published existing script logic without changes; independent patch threshold validation remains outstanding.

## 1.1.0 — candidate

- Correct candidate IIS2Bleed initial fixed floors; flag unresolved Server 2016 applicability.
- Return incomplete for ambiguous Hotpatch ranges and conflicting legacy DLL floors.
- Add candidate OS-specific DLL floors and native architecture guard.
- Document provisional patch matrix. Tests and independent validation outstanding.

- Recorded 15 anonymized live audit observations; added version and CVE/exit metadata. Automated tests and independent threshold validation remain outstanding.
