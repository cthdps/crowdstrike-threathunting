# RootKit ANALYST via Minidumps

**Status:** completed
**Priority:** medium
**Assignee:** ANALYST
**Created:** 2026-02-03

## Report Summary

Hunt Topic: RootKit ANALYST via Minidumps Hunt Analysts: ANALYST Research Ref: https://www.linkedin.com/posts/st%C3%A9fan-le-berre-1aa2b226_threathunting-malwareanalysis-blueteam-activity-7386317132541882368-qDGB Research Findings: Key Details Kernel‑level rootkits, operate below traditional security controls and can remain undetected for extended periods. This threat ANALYST initiative assesses organizational exposure to such advanced threats by leveraging memory minidumps, a forensic artifact routinely collected during system crashes and often overlooked as a proactive security signal. &nbsp; Kernel‑level rootkits operate below the operating system's standard security boundaries, giving attackers the ability to hide processes, elevate privileges, and manipulate system behavior while appearing invisible to endpoint protection tools. If successful, these attacks can enable: Long‑term unauthorized access to critical systems Undetected data exfiltration or transaction manipulation Regulatory, financial, and reputational damage Loss of confidence in the integrity of affected systems &nbsp; Critically, these threats do not generate traditional malware alerts and may appear as "clean systems" in standard security dashboards. Mitre Technique(s) &nbsp; Tactic Technique Explanation Persistence T1547.006: Kernel Modules and Extensions Attackers install or load malicious kernel drivers/modules to maintain persistence across reboots. Privilege Escalation T1068: Exploitation for Privilege Escalation Adversaries exploit kernel or OS vulnerabilities to gain elevated privileges, enabling unrestricted control of an endpoint. Defense Evasion T1553.002: Subvert Trust Controls: Code Signing Attackers abused trusted code-signing mechanisms to load kernel-level components without triggering security controls. &nbsp; T1562.001 - Disable or Modify Security Tools Kernel-level access is used to tamper with, disable, or blind endpoint security controls, allowing malicious activity to pr

## Queries

| # | Description | Type |
|---|-------------|------|
| 1 | Counts dump file creation events per host and aggregates associated file names, users, and processes. | FQL |
| 2 | Identifies driver loads where the certificate issuer is empty and publisher is empty or present, highlighting potentially unsigned or anomalously signed drivers. | FQL |
| 3 | Detects drivers loaded from user, AppData, or Temp directories while excluding certain known binaries, indicating suspicious driver deployments. | FQL |
| 4 | Finds rarely created boot or system start services with .sys images, excluding a specific known driver, to surface uncommon driver-based services. | FQL |
