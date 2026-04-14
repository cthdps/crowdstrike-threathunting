// Query 3 | Hunt: Hydro Kitten
// Detects execution of rclone, excluding command lines containing "demica," and summarizes usage by host, user, and hash.

#event_simpleName=ProcessRollup2
| FileName=/rclone/i
| CommandLine!=/demica/i
| groupBy([ ComputerName, UserName, CommandLine, ParentBaseFileName, SHA256HashData], function=[count(), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])
