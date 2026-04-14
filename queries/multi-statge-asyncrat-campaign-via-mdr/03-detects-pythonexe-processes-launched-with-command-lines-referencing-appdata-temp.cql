// Query 3 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Detects python.exe processes launched with command lines referencing AppData, Temp, or ProgramData directories.

#event_simpleName=ProcessRollup2
| ImageFileName=/\\DOMAIN\user/i
| CommandLine=/\\(AppData|Temp|ProgramData)\\/i
| table([@timestamp, aid, ComputerName, UserName, ImageFileName, CommandLine])
