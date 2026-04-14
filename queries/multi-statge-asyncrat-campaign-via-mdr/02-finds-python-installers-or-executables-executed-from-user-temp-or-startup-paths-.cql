// Query 2 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Finds python installers or executables executed from user, Temp, or Startup paths or by non-Administrator accounts.

#event_simpleName=ProcessRollup2
| ImageFileName=/python-.*\.(exe|msi)/i | (CommandLine=/\\Users\\|\\Temp\\|\\Startup\\/i OR UserName!="Administrator")
| table([@timestamp, aid, ComputerName, UserName, ImageFileName, CommandLine])
