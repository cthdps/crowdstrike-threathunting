// Query 5 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Detects Windows registry value updates referencing the PoisonX service path or value name.

#event_simpleName=RegGenericValueUpdate event_platform=Win
| RegObjectName=/\\System\\CurrentControlSet\\Services\\PoisonX/i OR RegValueName=/^PoisonX$/i
| table([@timestamp, ComputerName, UserName, RegObjectName, RegValueName])
| sort(@timestamp, order=desc)
