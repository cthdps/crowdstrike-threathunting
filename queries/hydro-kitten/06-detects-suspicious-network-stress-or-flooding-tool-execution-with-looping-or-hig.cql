// Query 6 | Hunt: Hydro Kitten
// Detects suspicious network stress or flooding tool execution with looping or high-volume arguments and an http-password parameter.

#event_simpleName=ProcessRollup2
| ImageFileName=/\\?(curl|wget|ab|siege|slowloris|hping|loic)\.exe$|\\?(curl|wget|ab|siege|slowloris|hping)$/i
| CommandLine=/(-s\s+.*loop|while.*true|for\s+.*in|bash\s+-c.*curl|bash\s+-c.*wget|infinite|repeat|flood|ddos|stress|attack|\-\-parallel|\-P\s+\d+|\-c\s+\d{3,}|\-n\s+\d{4,}|seq\s+\d+.*curl|seq\s+\d+.*wget|xargs.*curl|xargs.*wget)/i OR ParentBaseFileName=/\\?(bash|sh|cmd|powershell)\.exe$|\\?(bash|sh)$/i
| CommandLine=/http-password=/i
| select([ComputerName, UserName, ImageFileName, FileName, CommandLine, ParentBaseFileName, SHA256HashData, @timestamp])
| sort(field=@timestamp, order=desc, limit= max)
| ComputerName != vor1rbscechap29
