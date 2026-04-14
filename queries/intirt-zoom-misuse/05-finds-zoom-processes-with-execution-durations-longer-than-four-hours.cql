// Query 5 | Hunt: InTIRT: Zoom Misuse
// Finds Zoom processes with execution durations longer than four hours.

#event_simpleName=ProcessRollup2
// Filter for Zoom processes
| ImageFileName=/zoom/i
// Ensure we have timing information
| ProcessStartTime=*
// Calculate duration - if process has ended, use end time; otherwise use current observation
| case { ProcessEndTime=* AND ProcessEndTime > 0
| Duration := ProcessEndTime - ProcessStartTime; *
| Duration := ProcessDuration }
| Duration=*
// Filter for sessions longer than 4 hours (14400 seconds)
| Duration > 14400
// Convert to human-readable format
| StartTimeMs := ProcessStartTime * 1000
| formatTime(field=StartTimeMs, format="%Y-%m-%d %H:%M:%S", as="HumanReadableStartTime")
// Calculate duration in hours for readability
| DurationHoursRaw := Duration / 3600
| DurationHours := round(DurationHoursRaw)
// Display results
| table([ComputerName, UserSid, ImageFileName, HumanReadableStartTime, DurationHours, Duration])
| sort(Duration, order=desc)
