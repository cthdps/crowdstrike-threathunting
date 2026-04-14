// Query 4 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Identifies python.exe processes spawned by PowerShell, wscript, or cmd, indicating script-launched Python activity.

#event_simpleName=ProcessRollup2
| ImageFileName=/\\DOMAIN\user/i
| ParentBaseFileName=/powershell\.exe|wscript\.exe|cmd\.exe/i
| table([@timestamp, aid, ComputerName, UserName, ImageFileName, ParentBaseFileName, CommandLine])
