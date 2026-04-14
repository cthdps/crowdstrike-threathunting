// Query 5 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Detects python.exe processes executing reg add commands targeting Run keys, suggesting registry-based persistence creation.

#event_simpleName=ProcessRollup2
| ImageFileName=/\\DOMAIN\user/i
| CommandLine=/reg add.*\\Run/i
| table([@timestamp, aid, ComputerName, UserName, ImageFileName, CommandLine])
