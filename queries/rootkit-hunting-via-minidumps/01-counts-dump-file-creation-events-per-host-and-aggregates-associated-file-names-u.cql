// Query 1 | Hunt: RootKit ANALYST via Minidumps
// Counts dump file creation events per host and aggregates associated file names, users, and processes.

#event_simpleName=DmpFileWritten
| event_platform=Win
| groupBy([aid, ComputerName], function=[ count(as="DumpFileCount"), collect([TargetFileName, UserName, ContextBaseFileName], limit=10) ])
| sort(DumpFileCount, order=desc)
| table([aid, ComputerName, DumpFileCount, TargetFileName, UserName, ContextBaseFileName])
