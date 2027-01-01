# HomeGuard collector: READ-ONLY inventory of this Windows PC, as JSON on stdout.
# Works without admin rights. Anything it cannot read is reported as an error, never as "clean".
# Compatible with Windows PowerShell 5.1. Keep this file ASCII.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }

$sections = [ordered]@{}
$sigCache = @{}

function Add-Section([string]$Name, [scriptblock]$Body) {
    try { $sections[$Name] = @{ ok = $true; data = (& $Body) } }
    catch { $sections[$Name] = @{ ok = $false; error = [string]$_.Exception.Message } }
}

function To-Iso($d) { if ($d) { try { return ([datetime]$d).ToUniversalTime().ToString('o') } catch { } } return $null }

# Program path from a command line: quoted path, or the shortest prefix that is a real file.
function Get-ExePath([string]$Cmd) {
    if (-not $Cmd) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Cmd).Trim()
    $c = $c -replace '^\\\?\?\\', ''
    $c = $c -replace '^\\SystemRoot\\', ($env:SystemRoot + '\')
    $c = $c -replace '^(?i)system32\\', ($env:SystemRoot + '\System32\')
    if ($c.StartsWith('"')) { $e = $c.IndexOf('"', 1); if ($e -gt 1) { $c = $c.Substring(1, $e - 1) } }
    else {
        $parts = $c -split ' '; $acc = ''; $hit = $null
        foreach ($p in $parts) {
            $acc = if ($acc) { "$acc $p" } else { $p }
            foreach ($try in @($acc, "$acc.exe")) { if ([IO.File]::Exists($try)) { $hit = $try; break } }
            if ($hit) { break }
        }
        if ($hit) { $c = $hit }
        elseif ($c -match '(?i)^(.+?\.(exe|com|bat|cmd|scr|vbs|js|ps1|dll|sys))(\s|$)') { $c = $Matches[1] }
        else { $c = $parts[0] }
    }
    if ($c -and $c -notmatch '[\\/]') {
        $g = Get-Command $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($g) { $c = $g.Source }
    }
    return $c
}

function Get-Sig([string]$Path) {
    if (-not $Path) { return @{ status = 'NoPath'; signer = $null } }
    $k = $Path.ToLowerInvariant()
    if ($sigCache.ContainsKey($k)) { return $sigCache[$k] }
    $r = @{ status = 'Missing'; signer = $null }
    if ([IO.File]::Exists($Path)) {
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path
            $r.status = [string]$s.Status
            if ($s.SignerCertificate) {
                $r.signer = [string]$s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            }
        } catch { $r.status = 'Unreadable' }
    }
    $sigCache[$k] = $r
    return $r
}

function Describe([string]$Cmd) {
    $exe = Get-ExePath $Cmd
    $s = Get-Sig $exe
    return @{ command = $Cmd; exe = $exe; sig = $s.status; signer = $s.signer }
}

function Reg-Value([string]$Key, [string]$Name) {
    $k = Get-Item -LiteralPath $Key -ErrorAction SilentlyContinue
    if (-not $k) { return $null }
    return , $k.GetValue($Name, $null)   # the comma keeps byte[] values whole
}

Add-Section 'system' {
    $os = Get-CimInstance Win32_OperatingSystem
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    @{
        caption = [string]$os.Caption; build = [int]$os.BuildNumber; productType = [int]$os.ProductType
        lastBoot = To-Iso $os.LastBootUpTime; elevated = [bool]$admin
        user = [string]$env:USERNAME; profile = [string]$env:USERPROFILE; computer = [string]$env:COMPUTERNAME
        uac = Reg-Value 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    }
}

Add-Section 'defender' {
    $m = Get-MpComputerStatus
    @{
        serviceEnabled = [bool]$m.AMServiceEnabled; antivirus = [bool]$m.AntivirusEnabled
        realtime = [bool]$m.RealTimeProtectionEnabled; tamper = [bool]$m.IsTamperProtected
        mode = [string]$m.AMRunningMode; signatureUpdated = To-Iso $m.AntivirusSignatureLastUpdated
        lastQuickScan = To-Iso $m.QuickScanEndTime; lastFullScan = To-Iso $m.FullScanEndTime
    }
}

Add-Section 'threats' {
    @{ items = @(Get-MpThreat | ForEach-Object {
        @{ name = [string]$_.ThreatName; severity = [int]$_.SeverityID; active = [bool]$_.IsActive; executed = [bool]$_.DidThreatExecute }
    }) }
}

Add-Section 'exclusions' {
    $p = Get-MpPreference
    $all = @($p.ExclusionPath) + @($p.ExclusionProcess) + @($p.ExclusionExtension) | Where-Object { $_ }
    if (@($all | Where-Object { $_ -match 'administrator' }).Count) { throw 'Needs administrator rights' }
    @{ items = @($all | ForEach-Object { [string]$_ }) }
}

Add-Section 'products' {
    $f = { param($c) @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $c | ForEach-Object {
        @{ name = [string]$_.displayName; enabled = [bool]([int64]$_.productState -band 0x1000) } }) }
    @{ antivirus = @(& $f 'AntiVirusProduct'); firewall = @(& $f 'FirewallProduct') }
}

Add-Section 'firewall' {
    @{ profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        @{ name = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') } }) }
}

Add-Section 'updates' {
    $h = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
    $pend = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
            (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    $last = $null; $lid = $null
    if ($h.Count) { $last = To-Iso $h[0].InstalledOn; $lid = [string]$h[0].HotFixID }
    @{ last = $last; lastId = $lid; count = $h.Count; rebootPending = [bool]$pend }
}

Add-Section 'remote' {
    $deny = Reg-Value 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    $smb = $null
    try { $smb = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol }
    catch {
        $v = Reg-Value 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
        if ($null -ne $v) { $smb = [bool]$v }
    }
    @{ rdp = ($null -ne $deny -and [int]$deny -eq 0); smb1 = $smb }
}

Add-Section 'accounts' {
    $g = Get-LocalUser | Where-Object { [string]$_.SID -match '-501$' } | Select-Object -First 1
    # Only whether an autologon password is stored; its value is never output.
    $w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $stored = [bool](Reg-Value $w 'DefaultPassword')
    @{
        guestEnabled = [bool]($g -and $g.Enabled); autologonPassword = $stored
        admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { [string]$_.Name })
    }
}

Add-Section 'dns' {
    @{ servers = @(Get-DnsClientServerAddress | ForEach-Object { $a = $_; @($a.ServerAddresses) | Where-Object { $_ } | ForEach-Object {
        @{ adapter = [string]$a.InterfaceAlias; server = [string]$_ } } }) }
}

Add-Section 'hosts' {
    $n = @()
    foreach ($l in [IO.File]::ReadAllLines((Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'))) {
        $t = ($l -replace '#.*$', '').Trim() -split '\s+'
        if ($t.Count -ge 2) { for ($i = 1; $i -lt $t.Count; $i++) { $n += @{ ip = $t[0]; host = $t[$i] } } }
    }
    @{ items = @($n) }
}

Add-Section 'startup' {
    $out = @()
    $cv = 'Software\Microsoft\Windows\CurrentVersion'
    $ap = "$cv\Explorer\StartupApproved"
    $keys = @(
        @{ loc = 'HKCU-Run'; key = "HKCU:\$cv\Run"; ok = "HKCU:\$ap\Run" },
        @{ loc = 'HKLM-Run'; key = "HKLM:\$cv\Run"; ok = "HKLM:\$ap\Run" },
        @{ loc = 'HKLM-Run32'; key = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; ok = "HKLM:\$ap\Run32" },
        @{ loc = 'HKCU-RunOnce'; key = "HKCU:\$cv\RunOnce"; ok = $null },
        @{ loc = 'HKLM-RunOnce'; key = "HKLM:\$cv\RunOnce"; ok = $null }
    )
    foreach ($k in $keys) {
        $r = Get-Item -LiteralPath $k.key -ErrorAction SilentlyContinue
        if (-not $r) { continue }
        foreach ($n in $r.GetValueNames()) {
            if (-not $n) { continue }
            $d = Describe ([string]$r.GetValue($n))
            $d.location = $k.loc; $d.name = $n; $d.enabled = $true
            if ($k.ok) { $b = Reg-Value $k.ok $n; if ($b -is [byte[]] -and $b.Length) { $d.enabled = (($b[0] -band 1) -eq 0) } }
            $out += $d
        }
    }
    $sh = New-Object -ComObject WScript.Shell
    foreach ($f in @(@{ loc = 'HKCU-Folder'; dir = [Environment]::GetFolderPath('Startup'); ok = "HKCU:\$ap\StartupFolder" },
                     @{ loc = 'HKLM-Folder'; dir = [Environment]::GetFolderPath('CommonStartup'); ok = "HKLM:\$ap\StartupFolder" })) {
        if (-not $f.dir -or -not [IO.Directory]::Exists($f.dir)) { continue }
        foreach ($p in [IO.Directory]::GetFiles($f.dir)) {
            $n = [IO.Path]::GetFileName($p)
            if ($n -eq 'desktop.ini') { continue }
            $cmd = '"' + $p + '"'
            if ($n -like '*.lnk') { $s = $sh.CreateShortcut($p); if ($s.TargetPath) { $cmd = '"' + $s.TargetPath + '" ' + $s.Arguments } }
            $d = Describe $cmd
            $d.location = $f.loc; $d.name = $n; $d.enabled = $true
            $b = Reg-Value $f.ok $n; if ($b -is [byte[]] -and $b.Length) { $d.enabled = (($b[0] -band 1) -eq 0) }
            $out += $d
        }
    }
    @{ items = @($out) }
}

Add-Section 'tasks' {
    $out = @(); $total = 0; $noExe = 0
    foreach ($t in Get-ScheduledTask) {
        $total++
        $seen = $false
        foreach ($a in @($t.Actions)) {
            if (-not $a -or -not $a.Execute) { continue }
            $seen = $true
            $x = [string]$a.Execute
            if (-not $x.StartsWith('"')) { $x = '"' + $x + '"' }
            $d = Describe $x
            $d.command = ("$($a.Execute) $($a.Arguments)").Trim()
            # Windows' own tasks are listed only when they run something not signed by Microsoft.
            if ($t.TaskPath -like '\Microsoft\*' -and $d.sig -eq 'Valid' -and $d.signer -like 'Microsoft*' -and $d.command -notmatch '(?i)-e(nc|ncodedcommand)?\s') { continue }
            $d.path = [string]$t.TaskPath; $d.name = [string]$t.TaskName; $d.enabled = ([string]$t.State -ne 'Disabled')
            $out += $d
        }
        if (-not $seen) { $noExe++ }
    }
    @{ items = @($out); total = $total; withoutProgram = $noExe }
}

Add-Section 'services' {
    $out = @(); $total = 0
    foreach ($s in Get-CimInstance Win32_Service) {
        $total++
        if ($s.StartMode -ne 'Auto') { continue }
        $d = Describe ([string]$s.PathName)
        if ($d.sig -eq 'Valid' -and $d.signer -like 'Microsoft*') { continue }
        $d.name = [string]$s.Name; $d.display = [string]$s.DisplayName; $d.running = ($s.State -eq 'Running')
        $out += $d
    }
    @{ items = @($out); total = $total }
}

Add-Section 'network' {
    $procs = @{}
    foreach ($p in Get-Process) { $pp = $null; try { $pp = $p.Path } catch { }; $procs[[int]$p.Id] = @{ name = $p.ProcessName; path = $pp } }
    $est = @(); $lis = @()
    foreach ($c in Get-NetTCPConnection -State Established, Listen) {
        $p = $procs[[int]$c.OwningProcess]
        $n = $null; $x = $null; $sg = @{ status = 'NoPath'; signer = $null }
        if ($p) { $n = [string]$p.name; $x = $p.path; $sg = Get-Sig $x }
        $r = @{ process = $n; exe = $x; sig = $sg.status; signer = $sg.signer; localPort = [int]$c.LocalPort; localAddress = [string]$c.LocalAddress }
        if ([string]$c.State -eq 'Listen') { $lis += $r }
        else { $r.remote = [string]$c.RemoteAddress; $r.remotePort = [int]$c.RemotePort; $est += $r }
    }
    @{ established = @($est); listening = @($lis) }
}

Add-Section 'wmi' {
    $o = @()
    foreach ($c in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        $o += @(Get-CimInstance -Namespace root/subscription -ClassName $c | ForEach-Object {
            @{ kind = $c; name = [string]$_.Name; command = [string]$_.CommandLineTemplate } })
    }
    @{ items = @($o) }
}

Add-Section 'newServices' {
    $ev = @()
    try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = (Get-Date).AddDays(-14) }) }
    catch { if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    @{ items = @($ev | ForEach-Object {
        $d = Describe ([string]$_.Properties[1].Value)
        $d.at = To-Iso $_.TimeCreated; $d.name = [string]$_.Properties[0].Value
        $d
    }) }
}

@{ version = 1; at = [datetime]::UtcNow.ToString('o'); sections = $sections } | ConvertTo-Json -Depth 8 -Compress
