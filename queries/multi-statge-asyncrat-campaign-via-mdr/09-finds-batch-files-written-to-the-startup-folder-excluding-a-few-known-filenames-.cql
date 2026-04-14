// Query 9 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Finds batch files written to the Startup folder, excluding a few known filenames, indicating potential startup persistence.

#event_simpleName=/FileWritten/iF
| TargetFileName=/.*\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\.*\.bat/i
| TargetFileName!=/WebSafal|gpdocker|glue_stage/iF
| table([@timestamp, ComputerName, TargetFileName, FilePath])
