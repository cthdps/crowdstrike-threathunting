// Query 1 | Hunt: Multi-Statge AsyncRAT Campaign via MDR
// Identifies TCP DNS or network connections involving the domain trycloudfare.com, highlighting potential suspicious WebDAV-related traffic.

#event_simpleName=/DnsRequest|NetworkConnectIP4|FirewallSetRule/iF
| DomainName=/trycloudfare.com/iF
| Protocol=6 // TCP for WebDAV traffic
| table([@timestamp, ComputerName, DomainName, LocalAddressIP4, RemoteAddressIP4, LocalPort, RemotePort, Protocol, ConnectionDirection])
