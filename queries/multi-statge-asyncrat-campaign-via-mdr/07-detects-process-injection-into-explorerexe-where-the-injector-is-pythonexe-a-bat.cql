// Query 7 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Detects process injection into explorer.exe where the injector is python.exe, a batch file, or JavaScript on specified hosts.

#event_simpleName=ProcessInjection
| ComputerName=/enter|host|name/iF
| InjecteeImageFileName=/explorer\.exe/i
| InjectorImageFileName=/python\.exe|\.bat|\.js/i
//| bucket(span=3d, field=[ComputerName], function=[count(ComputerName, as="InjectionCount")], limit= 200)
//| InjectionCount < 5
//| InjectionCount != 0
| table([@timestamp, ComputerName, InjecteeImageFileName, InjectorImageFileName, ThreadStartAddress], limit=max)
