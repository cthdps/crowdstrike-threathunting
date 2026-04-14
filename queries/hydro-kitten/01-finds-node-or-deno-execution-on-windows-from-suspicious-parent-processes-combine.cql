// Query 1 | Hunt: Hydro Kitten
// Finds node or deno execution on Windows from suspicious parent processes combined with temp/user paths or URL-bearing command lines.

#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/node|deno/i
| ParentBaseFileName=/svchost|taskeng|taskhostw|winword|excel|powerpnt|outlook|mspub|msaccess|onenote/i | ( ImageFileName=/\\(Temp|Tmp|Public|AppData\\Local\\Temp|Users\\Public)\\|\\Users\\[^\\]+\\(Desktop|Downloads|AppData)\\/i OR CommandLine=/https?:\/\//i )
| table([ComputerName, UserName, ParentBaseFileName, ImageFileName, FileName, CommandLine, SHA256HashData, @timestamp])
