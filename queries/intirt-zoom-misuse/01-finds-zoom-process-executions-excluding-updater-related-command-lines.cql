// Query 1 | Hunt: InTIRT: Zoom Misuse
// Finds Zoom process executions excluding updater-related command lines.

#event_simpleName=ProcessRollup2
| FileName=/zoom/iF
| CommandLine!=/update/iF
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, CommandLine])
