# InTIRT: Zoom Misuse

**Status:** completed
**Priority:** medium
**Assignee:** ANALYST
**Created:** 2026-02-24

## Report Summary

Zoom Application Execution on ORGANIZATION Endpoints: Objective: Establish Zoom usage context, correlate with sensitive activity and identify conditions consistent with remote working. &nbsp; Identify endpoints actively using the Zoom desktop client . Which confirms usage, identifies parent process (browser vs explorer) and establishes session timing: &nbsp; #event_simpleName=ProcessRollup2 | FileName=/zoom/iF | CommandLine!=/update/iF | table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine]) &nbsp; Limitations : No visibility into chat, file transfer or remote control actions. Also extremely noisy - 2693 events over a 24 hour period. &nbsp; Zoom Sessions Overlapping With Sensitive Tooling Objective: Detect Zoom usage concurrent with IDEs, terminals or admin tools (which could be indicative of "someone else doing the work") &nbsp; This analysis identifies systems where Zoom was running concurrently with development, administrative, or terminal tools. The objective is to highlight potential exposure of sensitive activity during video conferencing sessions. Methodology Zoom Activity Identification Process execution logs were filtered to detect Zoom activity (e.g., zoom , zoom.exe ). Correlation with Sensitive Tools Systems running Zoom were correlated--using agent ID--with executions of: Development environments (e.g., VS Code, Visual Studio, IntelliJ, PyCharm, Eclipse, Xcode) Terminal and command-line tools (e.g., PowerShell, CMD, Windows Terminal, SSH clients) Administrative and infrastructure tools (e.g., MMC, Registry Editor, Active Directory tools, Group Policy Editor, PuTTY, WinSCP, FileZilla) Aggregation and Reporting Results were grouped by system to identify where Zoom was active alongside these tools, including frequency of concurrent execution. Include process start and end times, enabling us to identify when someone launched sensitive tools during a Zoom session &nbsp; // Find Zoom processes with their start and end times #event_simpleName=Proc

## Queries

| # | Description | Type |
|---|-------------|------|
| 1 | Finds Zoom process executions excluding updater-related command lines. | FQL |
| 2 | Identifies processes such as shells, terminals, IDEs, and admin tools that start while Zoom is running on the same endpoint. | FQL |
| 3 | Identifies hosts where Zoom is observed alongside developer, terminal, administrative, or remote access tools on the same endpoint. | FQL |
| 4 | Detects Zoom-named processes executing from non-standard installation paths or with unusual command lines. | FQL |
| 5 | Finds Zoom processes with execution durations longer than four hours. | FQL |
