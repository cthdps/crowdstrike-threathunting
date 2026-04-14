// Query 9 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Detects execution or command-line references to OSRLOADER on Windows systems.

#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^OSRLOADER(\.exe)?$/i OR CommandLine=/OSRLOADER/i
| table([@timestamp, ComputerName, UserName, FileName, ImageFileName, CommandLine, ParentBaseFileName, GrandParentBaseFileName, SHA256HashData])
| sort(@timestamp, order=desc)
