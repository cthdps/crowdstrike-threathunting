// Query 13 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Correlates suspicious service or driver-related execution with command lines referencing a specific device path GUID on the same host.

#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(sc\.exe|OSRLOADER(\.exe)?)$/i OR CommandLine=/(PoisonX|type\s*=\s*kernel|\.sys|OSRLOADER)/i
| join(query={
    #event_simpleName=/ProcessRollup2|CommandHistory|ScriptControlScanTelemetry/F event_platform=Win
    | CommandLine=/\\\\\.\\\{F8284233-48F4-4680-ADDD-F8284233\}/i
  }, field=[aid], key=[aid], include=[@timestamp, UserName, FileName, CommandLine, ParentBaseFileName], mode=inner, limit=200000)
| table([ComputerName, aid, @timestamp, UserName, FileName, CommandLine, ParentBaseFileName])
| sort(@timestamp, order=desc)
