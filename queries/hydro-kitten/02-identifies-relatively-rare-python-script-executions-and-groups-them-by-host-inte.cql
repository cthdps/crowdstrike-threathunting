// Query 2 | Hunt: Hydro Kitten
// Identifies relatively rare Python script executions and groups them by host, interpreter, script name, and hash.

#event_simpleName=ProcessRollup2
| in(FileName, values=["python.exe", "python", "py.exe"])
| CommandLine=/\.(py|pyw)(\s|$)/i
| ParentBaseFileName!=/ProviderTester/i
| regex("(?<PythonFileName>[^\\\\]+\.pyw?)", field=CommandLine)
| groupBy([ComputerName, FileName, PythonFileName, SHA256HashData], function=[count(), collect([ParentBaseFileName])])
| _count < 5
