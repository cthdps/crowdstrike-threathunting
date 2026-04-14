// Query 6 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Highlights python.exe executions whose command lines do not reference standard Program Files or expected Python installation paths.

#event_simpleName=ProcessRollup2
| ImageFileName=/\\DOMAIN\user/i
| CommandLine!=/\\(Program Files|Program Files \(x86\)|Python[0-9]*)\\/i
| table([@timestamp, aid, ComputerName, UserName, ImageFileName, CommandLine])
