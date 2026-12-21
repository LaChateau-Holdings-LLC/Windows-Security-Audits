# Candidate patch matrix — 1.1.0

These thresholds are provisional, supplied during review, and not independently validated against Microsoft file manifests. Do not treat a passing result as proof of protection.

| OS build | IIS2Bleed standard UBR / KB | NotNemesIIS standard UBR / KB | Hotpatch UBRs (respectively) |
|---|---|---|---|
| 26100 workstation, 26200, 26300 | 10248 / KB5135566 | 10251 / KB5143579 | 10185 / 10187 |
| 28000 | 3779 / KB5135564 | 3782 / KB5143578 | Unknown |
| 26100 server | 34029 / KB5134635 | 34034 / KB5143580 | 33917 / 33922 |
| 20348 | 6016 / KB5133464 | 6019 / KB5143584 | Not separately established |
| 17763 | 9623 / KB5134640 | 9625 / KB5143582 | Unknown |
| 14393 | Applicability unresolved | 9784 / KB5143581 | Unknown |

Hotpatch KBs: KB5134633 (Server 2025 IIS2Bleed), KB5143588 (Server 2025 NotNemesIIS), KB5143587 (Windows 11 NotNemesIIS). Builds between candidate Hotpatch and standard floors return 2; channel detection is not implemented.

## NemesIIS
Candidate 4.8.1 System.Web.dll build floors: 26300 = 10011 (KB5137299); 28000 = 9366 (KB5137297); 26100/26200 = 9366 (KB5137282); 22631 = 9366 (KB5137286). Server 2022: 4.8.1 = 9366 (KB5137284), 4.8 = 4813 (KB5137287). Server 2019/2016 4.8 = 4813; legacy 4.x = 4152. Conflicting .NET 3.5 thresholds for Server 2019 and 2022 require manual review. Existing runtime-family heuristics remain for other branches and need validation.

Sources to verify: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519 ; https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 .

Limited live endpoint observations are documented in [TEST-RESULTS.md](TEST-RESULTS.md). No automated tests have been executed. Windows 10 ESU/LTSC and unsupported platforms require further review.
