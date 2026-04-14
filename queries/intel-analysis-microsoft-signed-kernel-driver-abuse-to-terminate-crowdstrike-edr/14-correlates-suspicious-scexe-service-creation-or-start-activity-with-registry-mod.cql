// Query 14 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Correlates suspicious sc.exe service creation or start activity with registry modifications to the PoisonX service key on the same host.

#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^sc\.exe$/i
| CommandLine=/(create|start)/i
| CommandLine=/(PoisonX|type\s*=\s*kernel|\.sys)/i
| join(query={
    #event_simpleName=RegGenericValueUpdate event_platform=Win
    | RegObjectName=/\\System\\CurrentControlSet\\Services\\PoisonX/i OR RegValueName=/^PoisonX$/i
  }, field=[aid], key=[aid], include=[RegObjectName, RegValueName, @timestamp], mode=inner, limit=200000)
| table([ComputerName, UserName, FileName, CommandLine, ParentBaseFileName, RegObjectName, RegValueName, @timestamp])
| sort(@timestamp, order=desc)
