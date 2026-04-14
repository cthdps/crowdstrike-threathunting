// Query 4 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Searches process, command history, and script telemetry for command lines referencing the named device path \\.\{F8284233-48F4-4680-ADDD-F8284233}.

#event_simpleName=/ProcessRollup2|CommandHistory|ScriptControlScanTelemetry/F event_platform=Win
| CommandLine=/\\\\\.\\\{F8284233-48F4-4680-ADDD-F8284233\}/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName, GrandParentBaseFileName])
| sort(@timestamp, order=desc)
