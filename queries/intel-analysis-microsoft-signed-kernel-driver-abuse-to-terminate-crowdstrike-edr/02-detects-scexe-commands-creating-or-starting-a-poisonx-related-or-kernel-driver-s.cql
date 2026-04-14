// Query 2 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Detects sc.exe commands creating or starting a PoisonX-related or kernel driver service on Windows.

#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^sc\.exe$/i
| CommandLine=/(create|start)/i
| CommandLine=/(PoisonX|type\s*=\s*kernel|\.sys)/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName, GrandParentBaseFileName, SHA256HashData])
| sort(@timestamp, order=desc)
