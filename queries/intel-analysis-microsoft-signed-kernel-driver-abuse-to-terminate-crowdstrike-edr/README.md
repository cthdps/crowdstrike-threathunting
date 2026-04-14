# Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes

**Status:** in-progress
**Priority:** high
**Assignee:** ANALYST
**Created:** 2026-04-08
**Tags:** `intel-analysis` `T1562.001`

## Queries

| # | Description | Type |
|---|-------------|------|
| 1 | Searches Windows process and image hash events for the specified SHA256 hash and summarizes matching file executions or observations. | FQL |
| 2 | Detects sc.exe commands creating or starting a PoisonX-related or kernel driver service on Windows. | FQL |
| 3 | Detects execution or command-line references to OSRLOADER on Windows. | FQL |
| 4 | Searches process, command history, and script telemetry for command lines referencing the named device path \\.\{F8284233-48F4-4680-ADDD-F8284233}. | FQL |
| 5 | Detects Windows registry value updates referencing the PoisonX service path or value name. | FQL |
| 6 | Searches process, command history, and script telemetry for references to PoisonKiller or its GitHub repository. | FQL |
| 7 | Searches Windows process and image hash events for a specific SHA256 file hash and summarizes associated hosts, users, parent processes, and command lines. | FQL |
| 8 | Detects use of sc.exe to create or start a service associated with PoisonX, kernel driver configuration, or .sys files. | FQL |
| 9 | Detects execution or command-line references to OSRLOADER on Windows systems. | FQL |
| 10 | Searches process, command history, and script telemetry for command lines referencing a specific device path GUID. | FQL |
| 11 | Detects registry value updates involving the PoisonX service key or value name under CurrentControlSet\Services. | FQL |
| 12 | Searches process, command history, and script telemetry for references to PoisonKiller or its GitHub repository. | FQL |
| 13 | Correlates suspicious service or driver-related execution with command lines referencing a specific device path GUID on the same host. | FQL |
| 14 | Correlates suspicious sc.exe service creation or start activity with registry modifications to the PoisonX service key on the same host. | FQL |
| 15 | Uses PowerShell to inspect the PoisonX system driver service, its registry service key, and enumerate kernel driver services. | PowerShell |
| 16 | Uses PowerShell to search for .sys files matching a specific SHA256 hash and review recent driver signature details. | PowerShell |
