// Query 12 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Searches process, command history, and script telemetry for references to PoisonKiller or its GitHub repository.

#event_simpleName=/ProcessRollup2|CommandHistory|ScriptControlScanTelemetry/F event_platform=Win
| CommandLine=/(github\.com\/j3h4ck\/PoisonKiller|PoisonKiller)/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName, GrandParentBaseFileName])
| sort(@timestamp, order=desc)
