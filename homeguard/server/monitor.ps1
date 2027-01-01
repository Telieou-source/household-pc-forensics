# HomeGuard monitor: READ-ONLY. Every few seconds writes one JSON line: open TCP connections, traffic counters and the DNS cache.
# Ends by itself when the app that started it closes. Compatible with Windows PowerShell 5.1. Keep this file ASCII.
param([Parameter(Mandatory)][int]$ParentPid, [ValidateRange(2,60)][int]$Every = 5, [int]$Ticks = 0)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
$sigs = @{}; $names = @{}; $n = 0

function Get-Sig([string]$Path) {
    if (-not $Path) { return @{ sig = 'NoPath'; signer = $null } }
    if ($sigs.ContainsKey($Path)) { return $sigs[$Path] }
    $r = @{ sig = 'Unreadable'; signer = $null }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Path
        $r.sig = [string]$s.Status
        if ($s.SignerCertificate) { $r.signer = [string]$s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }
    } catch { }
    $sigs[$Path] = $r
    return $r
}

while ($true) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    if (-not (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue)) { exit 0 }
    try {
        $rx = [long]0; $tx = [long]0
        foreach ($i in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            # Only adapters with a route out, so virtual adapters are not counted twice.
            if ([string]$i.OperationalStatus -ne 'Up' -or [string]$i.NetworkInterfaceType -eq 'Loopback') { continue }
            if ($i.GetIPProperties().GatewayAddresses.Count -eq 0) { continue }
            $st = $i.GetIPv4Statistics(); $rx += $st.BytesReceived; $tx += $st.BytesSent
        }
        $live = @{}; $new = @{}
        foreach ($p in Get-Process) { $live[[int]$p.Id] = $p }
        $conns = @(Get-NetTCPConnection -State Established, Listen, SynSent -ErrorAction SilentlyContinue | ForEach-Object {
            $id = [int]$_.OwningProcess
            $p = $live[$id]
            if ($p -and $names[$id] -ne $p.ProcessName) {
                $names[$id] = $p.ProcessName
                $x = $null; try { $x = [string]$p.Path } catch { }
                $s = Get-Sig $x
                $new["$id"] = @{ name = [string]$p.ProcessName; exe = $x; sig = $s.sig; signer = $s.signer }
            }
            , @($id, ([string]$_.State).Substring(0, 1), [string]$_.LocalAddress, [int]$_.LocalPort, [string]$_.RemoteAddress, [int]$_.RemotePort)
        })
        $out = @{ rx = $rx; tx = $tx; conns = $conns; procs = $new }
        if ($n % 3 -eq 0) {
            try { $out.dns = @(Get-DnsClientCache | Where-Object { $_.Data -and ([int]$_.Type -eq 1 -or [int]$_.Type -eq 28) } | ForEach-Object { , @([string]$_.Entry, [string]$_.Data) }) } catch { }
        }
        $line = $out | ConvertTo-Json -Depth 4 -Compress
    } catch { $line = @{ error = [string]$_.Exception.Message } | ConvertTo-Json -Compress }
    [Console]::Out.WriteLine($line); [Console]::Out.Flush()
    $n++
    if ($Ticks -and $n -ge $Ticks) { exit 0 }
    $left = $Every * 1000 - $sw.ElapsedMilliseconds
    if ($left -gt 0) { Start-Sleep -Milliseconds $left }
}
