// Query 8 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Detects use of sc.exe to create or start a service associated with PoisonX, kernel driver configuration, or .sys files.

#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^sc\.exe$/i
| CommandLine=/(create|start)/i
| CommandLine=/(PoisonX|type\s*=\s*kernel|\.sys)/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName, GrandParentBaseFileName, SHA256HashData])
| sort(@timestamp, order=desc)
