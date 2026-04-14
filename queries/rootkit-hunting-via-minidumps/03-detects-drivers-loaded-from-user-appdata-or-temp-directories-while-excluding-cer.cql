// Query 3 | Hunt: RootKit ANALYST via Minidumps
// Detects drivers loaded from user, AppData, or Temp directories while excluding certain known binaries, indicating suspicious driver deployments.

#event_simpleName=DriverLoad
| ImageFileName=/\\(Temp|AppData|Users)\\|\\Windows\\Temp\\/i
| ImageFileName!=/Defender|EpsonPA|entryprotect|Tdk|mst64|AlSysIO64|puz/i
| table([@timestamp, ComputerName, ImageFileName, SHA256HashData, MD5HashData, ServiceDisplayName, CertificateIssuer, CertificateThumbprint])
