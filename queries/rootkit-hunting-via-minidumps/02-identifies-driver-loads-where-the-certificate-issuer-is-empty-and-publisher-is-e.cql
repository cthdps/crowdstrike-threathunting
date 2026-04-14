// Query 2 | Hunt: RootKit ANALYST via Minidumps
// Identifies driver loads where the certificate issuer is empty and publisher is empty or present, highlighting potentially unsigned or anomalously signed drivers.

#event_simpleName=DriverLoad
| CertificatePublisher="" OR CertificatePublisher=*
| CertificateIssuer=""
| table([aid, ComputerName, @timestamp, ImageFileName, SHA256HashData, CertificatePublisher, CertificateIssuer, ServiceDisplayName, DriverLoadFlags])
| sort(@timestamp, order=desc)
