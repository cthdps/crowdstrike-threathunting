// Query 5 | Hunt: Hydro Kitten
// Identifies ASPX file writes in IIS-related web directories on the specified host and summarizes write activity.

#event_simpleName=/FileWritten|FileCreateInfo/i
| TargetFileName=/inetpub\\wwwroot|FrontEnd\\HttpProxy|ClientAccess/i
| TargetFileName=/\.aspx?$/i
| ComputerName=/eq-d-as01/i
| groupBy([aid, ComputerName, TargetFileName, SHA256HashData], function=[count(as=writeCount), min(@timestamp, as=firstSeen), max(@timestamp, as=lastSeen)], limit=max)
