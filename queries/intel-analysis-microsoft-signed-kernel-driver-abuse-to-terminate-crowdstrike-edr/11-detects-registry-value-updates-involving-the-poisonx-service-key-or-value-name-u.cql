// Query 11 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Detects registry value updates involving the PoisonX service key or value name under CurrentControlSet\Services.

#event_simpleName=RegGenericValueUpdate event_platform=Win
| RegObjectName=/\\System\\CurrentControlSet\\Services\\PoisonX/i OR RegValueName=/^PoisonX$/i
| table([@timestamp, ComputerName, UserName, RegObjectName, RegValueName])
| sort(@timestamp, order=desc)
