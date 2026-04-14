// Query 1 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes
// Searches Windows process and image hash events for the specified SHA256 hash and summarizes matching file executions or observations.

#event_simpleName=/ProcessRollup2|ImageHash/F event_platform=Win
| SHA256HashData="6fbaad2f00afaa94723fa7d5bd46e7ea4babb7ce478a8e7229ce7bd4b85e0f51"
| MatchedFile := coalesce([ImageFileName, FileName])
| groupBy([aid, ComputerName, MatchedFile, SHA256HashData], function=[count(as=EventCount), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen), collect([UserName, ParentBaseFileName, CommandLine], limit=20)])
| sort(LastSeen, order=desc)
| table([ComputerName, MatchedFile, SHA256HashData, EventCount, FirstSeen, LastSeen, UserName, ParentBaseFileName, CommandLine])
