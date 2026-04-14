// Query 10 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Detects PowerShell executions containing 'amsiInitFailed' in the command line, indicative of AMSI bypass attempts.

#event_simpleName=ProcessRollup2
| ImageFileName=/powershell/iF
| CommandLine=/amsiInitFailed/iF
| table([ComputerName, UserName, ImageFileName, CommandLine], limit=20000)
