<# Query 15 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes | Uses PowerShell to inspect the PoisonX system driver service, its registry service key, and enumerate kernel driver services. #>

$serviceName = 'PoisonX'
Write-Host '=== Service lookup ==='
Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -eq $serviceName -or $_.DisplayName -eq $serviceName } |
    Select-Object Name, DisplayName, State, StartMode, PathName, ServiceType

Write-Host "`n=== Registry service key lookup ==="
$svcPath = 'HKLM:\DOMAIN\user\Services'
Get-ChildItem $svcPath -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -eq $serviceName } |
    ForEach-Object {
        Get-ItemProperty $_.PSPath | Select-Object PSChildName, ImagePath, Type, Start, ErrorControl
    }

Write-Host "`n=== Kernel driver services (top 100) ==="
Get-CimInstance Win32_SystemDriver |
    Sort-Object Name |
    Select-Object -First 100 Name, State, StartMode, PathName, ServiceType
