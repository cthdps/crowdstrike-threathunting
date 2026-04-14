// Query 4 | Hunt: Hydro Kitten
// Detects string value modifications to the Windows CurrentVersion\Run registry key for autorun persistence.

#event_simpleName=AsepValueUpdate OR #event_simpleName=RegGenericValueUpdate
| RegObjectName=/\\Software\\Microsoft\\Windows\\CurrentVersion\\Run$/i
| RegType=1
| table([ComputerName, RegObjectName, RegValueName, RegStringValue, ImageFileName, UserName])
