<# Query 16 | Hunt: Intel Analysis: Microsoft-signed kernel driver abuse to terminate CrowdStrike EDR processes | Uses PowerShell to search for .sys files matching a specific SHA256 hash and review recent driver signature details. #>

$targetHash = '6fbaad2f00afaa94723fa7d5bd46e7ea4babb7ce478a8e7229ce7bd4b85e0f51'
$paths = @('C:\Windows\System32\drivers')

Write-Host '=== Searching for matching driver hash ==='
Get-ChildItem -Path $paths -Filter *.sys -File -ErrorAction SilentlyContinue |
    ForEach-Object {
        try {
            $hash = Get-FileHash -Path $_.FullName -Algorithm SHA256 -ErrorAction Stop
            if ($hash.Hash -ieq $targetHash) {
                $sig = Get-AuthenticodeSignature -FilePath $_.FullName
                [PSCustomObject]@{
                    Path = $_.FullName
                    SHA256 = $hash.Hash
                    Signer = $sig.SignerCertificate.Subject
                    Status = $sig.Status
                }
            }
        } catch {}
    }

Write-Host "`n=== Optional: review signature details for all .sys files modified in the last 30 days ==="
$cutoff = (Get-Date).AddDays(-30)
Get-ChildItem -Path $paths -Filter *.sys -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -ge $cutoff } |
    Select-Object -First 100 |
    ForEach-Object {
        $sig = Get-AuthenticodeSignature -FilePath $_.FullName
        [PSCustomObject]@{
            Path = $_.FullName
            LastWriteTime = $_.LastWriteTime
            SignatureStatus = $sig.Status
            Signer = $sig.SignerCertificate.Subject
        }
    }
