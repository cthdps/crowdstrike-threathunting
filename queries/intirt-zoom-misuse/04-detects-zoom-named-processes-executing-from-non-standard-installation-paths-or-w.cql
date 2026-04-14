// Query 4 | Hunt: InTIRT: Zoom Misuse
// Detects Zoom-named processes executing from non-standard installation paths or with unusual command lines.

#event_simpleName=ProcessRollup2
| FileName=/zoom/i
// Exclude standard Zoom installation paths
| ImageFileName!=/\\Program Files\\Zoom\\/I
| ImageFileName!=/ZoomVDI/I
| ImageFileName!=/\\Program Files \(x86\)\\Zoom\\/i
| ImageFileName!=/\\AppData\\Roaming\\Zoom\\/i
| ImageFileName!=/\\Applications\\DOMAIN\user\.app\//i
| ImageFileName!=/\/opt\/zoom\//i
| ImageFileName!=/\/usr\/share\/zoom\//i
| CommandLine!=/Updater|ZoomIt/iF
| table([ComputerName, UserName, ImageFileName, CommandLine, SHA256HashData, ProcessStartTime])
