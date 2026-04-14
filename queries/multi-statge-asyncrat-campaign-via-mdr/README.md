# Multi-Statge AsyncRAT Campaign via MDR

**Status:** completed
**Priority:** medium
**Assignee:** ANALYST
**Created:** 2026-01-06

## Report Summary

Hunt Topic: Multi-Stage AsyncRAT Campaign via MDR Hunt Analysts: ANALYST Research Ref: https://www.trendmicro.com/en_us/research/26/a/analyzing-a-a-multi-stage-asyncrat-campaign-via-mdr.html Research Findings: Key Details Threat actors are running a sophisticated multi‑stage AsyncRAT campaign that abuses trusted cloud services to evade detection. The attackers host malicious payloads on Cloudflare's free‑tier infrastructure and TryCloudflare tunnelling domains, making their traffic blend in with legitimate services. The campaign begins with phishing emails delivered via Dropbox links, where victims receive deceptive double‑extension files (.pdf.url) that display a legitimate PDF to reduce suspicion while executing hidden scripts. Once launched, the infection chain downloads legitimate Python components from official sources and builds a full Python environment on the victim machine. This environment is then abused to perform code injection into explorer.exe, enabling stealthy execution. &nbsp; To maintain persistence, the attackers use: Startup folder scripts (e.g., ahke.bat, olsm.bat) WebDAV mounting Living‑off‑the‑land techniques such as Windows Script Host and PowerShell These techniques help the malware operate quietly and avoid traditional detection. &nbsp; Overall, this campaign demonstrates a trend of attackers leveraging legitimate cloud platforms, trusted downloads, and native system tools to hide malicious operations and deliver AsyncRAT with high reliability and low visibility. Mitre Technique(s) &nbsp; Tactic Technique Explanation Initial Access T1566.002: Phishing: Spearphishing Link Dropbox phishing links using .pdf.url fiels Execution T1059.001: Command and Scripting Editor T1059.005: Command and Scripting Editor: Visual Basic T1059.006: Command and Scripting Editor: Python WSH, PowerShell and Python Execution Persistence T1547.001: Registry Run Keys: Startup Folder T1547.012: Boot or Logon AutoStart Execution Startup scripts, WebDAV mount persis

## Queries

| # | Description | Type |
|---|-------------|------|
| 1 | Identifies TCP DNS or network connections involving the domain trycloudfare.com, highlighting potential suspicious WebDAV-related traffic. | FQL |
| 2 | Finds python installers or executables executed from user, Temp, or Startup paths or by non-Administrator accounts. | FQL |
| 3 | Detects python.exe processes launched with command lines referencing AppData, Temp, or ProgramData directories. | FQL |
| 4 | Identifies python.exe processes spawned by PowerShell, wscript, or cmd, indicating script-launched Python activity. | FQL |
| 5 | Detects python.exe processes executing reg add commands targeting Run keys, suggesting registry-based persistence creation. | FQL |
| 6 | Highlights python.exe executions whose command lines do not reference standard Program Files or expected Python installation paths. | FQL |
| 7 | Detects process injection into explorer.exe where the injector is python.exe, a batch file, or JavaScript on specified hosts. | FQL |
| 8 | Correlates explorer.exe processes with injected threads or network connections to external IPs, exposing potentially compromised explorer instances. | FQL |
| 9 | Finds batch files written to the Startup folder, excluding a few known filenames, indicating potential startup persistence. | FQL |
| 10 | Detects PowerShell executions containing 'amsiInitFailed' in the command line, indicative of AMSI bypass attempts. | FQL |
