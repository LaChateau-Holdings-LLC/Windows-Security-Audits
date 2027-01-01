# Live test results — December 21, 2026

15 observed audit executions across three anonymized endpoints matched configured expectations. These are operator-supplied observations, not automated tests or independent vendor validation.

| Endpoint / stage | OS build | IIS2Bleed | NotNemesIIS | NemesIIS |
|---|---|---|---|---|
| Server A, IIS absent | 20348.5870 | Review | N/A | N/A |
| Workstation A, IIS absent | 26300.10251 | Current | N/A | N/A |
| Server B, IIS and ASP.NET present, initial | 20348.5870 | Review | Review | Review |
| Server B, after .NET servicing reboot | 20348.5870 | Review | Review | Current |
| Server B, after OS servicing reboot | 20348.6019 | Current | Current | Current |

Server B's 32-bit and 64-bit System.Web.dll versions changed from 4.8.4805.0 to 4.8.4813.0. Pending restart indicator cleared. IIS and ASP.NET remained installed. The workstation output confirmed the revised minimum 26300.10248.

Limitations: exact source revision not established for every execution; NemesIIS numeric exit codes not independently captured; Hotpatch, unsupported platforms, reboot-only failures, other runtime branches and automated Pester tests remain untested. Release output metadata changes were made after these observations and have not been executed. These audits do not establish exploitability or absence of compromise.
