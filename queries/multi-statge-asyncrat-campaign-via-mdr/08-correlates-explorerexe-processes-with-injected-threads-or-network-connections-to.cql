// Query 8 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Correlates explorer.exe processes with injected threads or network connections to external IPs, exposing potentially compromised explorer instances.

#event_simpleName=InjectedThread OR #event_simpleName=NetworkConnectIP4 OR #event_simpleName=ProcessRollup2
| join(query={ #event_simpleName=ProcessRollup2 ImageFileName=/\\DOMAIN\user/i }, include=[ImageFileName, CommandLine], field=[aid, ContextProcessId], key=[aid, TargetProcessId], mode=inner)
| RemoteAddressIP4!=/10.|172./iF
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, RemoteAddressIP4, RemotePort])
