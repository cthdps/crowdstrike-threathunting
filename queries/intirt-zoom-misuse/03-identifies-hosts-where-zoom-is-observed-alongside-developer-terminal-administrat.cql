// Query 3 | Hunt: InTIRT: Zoom Misuse
// Identifies hosts where Zoom is observed alongside developer, terminal, administrative, or remote access tools on the same endpoint.

#event_simpleName=ProcessRollup2
| FileName=/zoom/iF
| join( { #event_simpleName=ProcessRollup2 | FileName=/(code|code\.exe|visual studio|devenv\.exe|intellij|pycharm|eclipse|android studio|xcode|sublime_text|atom|notepad\+\+|vim|nvim|emacs|powershell|pwsh|cmd\.exe|terminal|iterm|gnome-terminal|konsole|wt\.exe|mmc\.exe|regedit|compmgmt\.msc|dsa\.msc|dnsmgmt\.msc|gpedit\.msc|secpol\.msc|putty|winscp|filezilla|ssh)/i | rename(field="FileName", as="ConcurrentToolFileName") | rename(field="ImageFileName", as="ConcurrentToolImageFileName") | rename(field="CommandLine", as="ConcurrentToolCommandLine") }, field=aid, include=[ConcurrentToolFileName, ConcurrentToolImageFileName, ConcurrentToolCommandLine], mode=inner )
| groupBy([aid, ComputerName], function=[ collect([FileName, ConcurrentToolFileName, ConcurrentToolImageFileName]), count(as=ConcurrentProcessCount) ])
| table([ComputerName, aid, FileName, ConcurrentToolFileName, ConcurrentToolImageFileName, ConcurrentProcessCount])
