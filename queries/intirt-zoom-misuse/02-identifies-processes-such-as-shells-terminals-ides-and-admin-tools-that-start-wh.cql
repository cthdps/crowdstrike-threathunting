// Query 2 | Hunt: InTIRT: Zoom Misuse
// Identifies processes such as shells, terminals, IDEs, and admin tools that start while Zoom is running on the same endpoint.

#event_simpleName=ProcessRollup2
| FileName=/Zoom/iF
| rename(field=TargetProcessId, as=ZoomProcessId)
| rename(field=ProcessStartTime, as=ZoomStartTime)
| rename(field=ProcessEndTime, as=ZoomEndTime)
| select([aid, ComputerName, ZoomProcessId, ZoomStartTime, ZoomEndTime, FileName])
// Self-join to find concurrent tool processes
| selfJoinFilter(field=[aid], where=[ { #event_simpleName=ProcessRollup2 | ImageFileName=/\\(cmd|powershell|pwsh|bash|terminal|iterm|code|vscode|devenv|idea|pycharm|webstorm|eclipse|netbeans|dsregcmd|wmic|mmc|regedit|taskmgr)\.exe/i
| rename(field=TargetProcessId, as=ToolProcessId)
| rename(field=ProcessStartTime, as=ToolStartTime)
| rename(field=ProcessEndTime, as=ToolEndTime)
| rename(field=ImageFileName, as=ConcurrentToolImageFileName)
| rename(field=FileName, as=ConcurrentToolFileName) } ])
// Filter: Tool must start AFTER Zoom starts (Zoom launched first)
| test(ToolStartTime >= ZoomStartTime)
// Filter: Tool start time must be before Zoom ends (overlap condition)
// Handle case where ZoomEndTime=0 (still running)
| case { test(ZoomEndTime == 0); test(ToolStartTime <= ZoomEndTime); }
// Format times for readability
| formatTime(field=ZoomStartTime, format="%Y-%m-%d %H:%M:%S", as=ZoomStartTimeFormatted)
| formatTime(field=ToolStartTime, format="%Y-%m-%d %H:%M:%S", as=ToolStartTimeFormatted)
// Group and count concurrent processes
| groupBy([aid, ComputerName, FileName, ConcurrentToolFileName, ConcurrentToolImageFileName], function=[count(as=ConcurrentProcessCount), selectLast([ZoomStartTimeFormatted, ToolStartTimeFormatted])])
| sort(ConcurrentProcessCount, order=desc)
| table([ComputerName, FileName, ZoomStartTimeFormatted, ConcurrentToolFileName, ConcurrentToolImageFileName, ToolStartTimeFormatted, ConcurrentProcessCount, aid])
