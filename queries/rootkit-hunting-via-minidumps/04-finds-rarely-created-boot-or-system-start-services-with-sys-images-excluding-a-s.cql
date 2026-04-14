// Query 4 | Hunt: RootKit ANALYST via Minidumps
// Finds rarely created boot or system start services with .sys images, excluding a specific known driver, to surface uncommon driver-based services.

#event_simpleName=CreateService
| ServiceStart=0 OR ServiceStart=1
// ServiceStart=0 (SERVICE_BOOT_START) - driver loaded during boot by winload
// ServiceStart=1 (SERVICE_SYSTEM_START) - driver loaded during kernel initialization
| ServiceImagePath=/\.sys/i
| ServiceImagePath!=/PGDriver/i
// Group by ServiceImagePath and count occurrences
| groupBy([ServiceImagePath], function=count(as=ServiceCount))
// Filter for rare events - those seen less than 5 times
| ServiceCount < 5
// Sort by count to show rarest first
| sort(order=asc, ServiceCount)
| table([ServiceImagePath, ServiceCount])
