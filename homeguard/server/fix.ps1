# HomeGuard fixer: performs ONE action from a fixed list, only after the person at this PC clicks Yes.
# The dialog is shown by the same process that makes the change, so what is approved is what runs.
# Exit codes: 0 done, 2 declined, 3 failed, 4 not possible from this app. Keep this file ASCII.
param(
    [Parameter(Mandatory)][ValidateSet('enable_firewall','enable_defender_realtime','update_defender','quick_scan','disable_smb1','disable_rdp','disable_guest','disable_startup','enable_startup','disable_task','enable_task','block_ip','unblock_ip')][string]$Fix,
    [string]$ArgsB64 = 'e30=',
    [ValidateSet('Claude','App')][string]$Source = 'Claude',
    [switch]$Relaunched
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Fail([string]$m, [int]$code = 3) { [Console]::Error.WriteLine($m); exit $code }

try {
    if ($ArgsB64 -notmatch '^[A-Za-z0-9+/=]+$') { throw 'Bad arguments' }
    $a = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ArgsB64)) | ConvertFrom-Json

    $ap = 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
    $keys = @{ 'HKCU-Run' = "HKCU:\$ap\Run"; 'HKLM-Run' = "HKLM:\$ap\Run"; 'HKLM-Run32' = "HKLM:\$ap\Run32"
               'HKCU-Folder' = "HKCU:\$ap\StartupFolder"; 'HKLM-Folder' = "HKLM:\$ap\StartupFolder" }

    # Same reversible switch that Task Manager's "Startup apps" page uses. Nothing is deleted.
    function Set-Startup([bool]$On) {
        $k = $keys[[string]$a.location]
        if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force | Out-Null }
        $b = New-Object byte[] 12
        if ($On) { $b[0] = 2 } else { $b[0] = 3; [BitConverter]::GetBytes([datetime]::UtcNow.ToFileTimeUtc()).CopyTo($b, 4) }
        New-ItemProperty -LiteralPath $k -Name ([string]$a.name) -Value $b -PropertyType Binary -Force | Out-Null
    }

    $admin = $true
    switch ($Fix) {
        'enable_firewall' {
            if (@('Domain','Private','Public') -cnotcontains [string]$a.profile) { throw 'Bad firewall profile' }
            $text = "Turn ON Windows Firewall for the $($a.profile) profile."
            $do = { Set-NetFirewallProfile -Name $a.profile -Enabled True }
        }
        'enable_defender_realtime' { $text = 'Turn ON Microsoft Defender real-time protection.'; $do = { Set-MpPreference -DisableRealtimeMonitoring $false; if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { throw 'Defender did not turn on. Another antivirus or a policy may control it.' } } }
        'update_defender' { $text = 'Update Microsoft Defender virus definitions.'; $do = { Update-MpSignature } }
        'quick_scan' { $text = 'Run a Microsoft Defender quick scan (can take several minutes).'; $do = { Start-MpScan -ScanType QuickScan } }
        'disable_smb1' { $text = 'Turn OFF SMB1 file sharing on this PC. Very old printers or network drives that only speak SMB1 will stop connecting to it.'; $do = { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force } }
        'disable_rdp' { $text = 'Turn OFF Remote Desktop into this PC. If you are connected through it now, you may not be able to reconnect.'; $do = { Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1 } }
        'disable_guest' { $text = 'Turn OFF the built-in Guest account.'; $do = { Get-LocalUser | Where-Object { [string]$_.SID -match '-501$' } | Disable-LocalUser } }
        { $_ -in 'disable_startup','enable_startup' } {
            if (-not $keys.ContainsKey([string]$a.location) -or -not $a.name) { throw 'Bad startup entry' }
            $admin = ([string]$a.location).StartsWith('HKLM')
            $on = ($Fix -eq 'enable_startup')
            $verb = if ($on) { 'ALLOW' } else { 'STOP' }
            $text = "$verb this program starting with Windows:`n`n$($a.name)`n$($a.command)"
            $do = { Set-Startup $on }
        }
        { $_ -in 'disable_task','enable_task' } {
            if (-not $a.name -or -not ([string]$a.path).StartsWith('\') -or $a.path -like '\Microsoft\*') { throw 'Bad scheduled task' }
            $verb = if ($Fix -eq 'enable_task') { 'Turn ON' } else { 'Turn OFF' }
            $text = "$verb this scheduled task:`n`n$($a.path)$($a.name)`n$($a.command)"
            $do = {
                $t = @(Get-ScheduledTask | Where-Object { $_.TaskPath -ceq $a.path -and $_.TaskName -ceq $a.name })
                if ($t.Count -ne 1) { throw 'Task not found' }
                if ($Fix -eq 'enable_task') { $t[0] | Enable-ScheduledTask | Out-Null } else { $t[0] | Disable-ScheduledTask | Out-Null }
            }
        }
        { $_ -in 'block_ip','unblock_ip' } {
            $ip = $null
            if (-not [Net.IPAddress]::TryParse([string]$a.ip, [ref]$ip)) { throw 'Bad IP address' }
            $rule = "HomeGuard block $ip"
            if ($Fix -eq 'block_ip') {
                $text = "BLOCK all traffic between this PC and $ip`n`nSites or apps using that address will stop working until you undo it."
                $do = { foreach ($d in 'Outbound','Inbound') { New-NetFirewallRule -DisplayName $rule -Direction $d -Action Block -RemoteAddress ([string]$ip) | Out-Null } }
            } else {
                $text = "REMOVE HomeGuard's block on $ip"
                $do = { Get-NetFirewallRule -DisplayName $rule | Remove-NetFirewallRule }
            }
        }
    }

    if (-not $admin) {
        # The Store build of a desktop app writes HKCU to a private copy, so the change would not be real.
        Add-Type -Namespace HG -Name Pkg -MemberDefinition '[DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern int GetCurrentPackageFullName(ref int len, System.Text.StringBuilder name);'
        $len = 0
        if ([HG.Pkg]::GetCurrentPackageFullName([ref]$len, $null) -ne 15700) {
            Fail 'Windows isolates this app from your personal startup settings, so this must be done by hand: Task Manager > Startup apps.' 4
        }
    }

    $id = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($admin -and -not $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        if ($Relaunched) { throw 'Administrator rights were not granted' }
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $line = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -Fix $Fix -ArgsB64 $ArgsB64 -Source $Source -Relaunched"
        try { $p = Start-Process -FilePath $ps -ArgumentList $line -Verb RunAs -Wait -PassThru -WindowStyle Hidden }
        catch { Fail 'The Windows administrator prompt was declined.' 2 }
        if ($null -eq $p.ExitCode) { Fail 'The outcome is unknown. Run a fresh check to see the current state.' 3 }
        if ($p.ExitCode -eq 3) { Fail 'The change failed while running as administrator.' 3 }
        exit $p.ExitCode
    }

    Add-Type -AssemblyName System.Windows.Forms
    $who = if ($Source -eq 'App') { 'You asked HomeGuard' } else { 'Claude is asking' }
    $owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false }
    $ans = [System.Windows.Forms.MessageBox]::Show($owner, "$who to make this change:`n`n$text`n`nAllow it?", 'HomeGuard - approve this change?', 'YesNo', 'Warning', 'Button2')
    $owner.Dispose()
    if ([string]$ans -ne 'Yes') { Fail 'Declined at the PC.' 2 }

    try { & $do }
    catch {
        [void][System.Windows.Forms.MessageBox]::Show("The change failed:`n`n$($_.Exception.Message)", 'HomeGuard')
        throw
    }
    exit 0
} catch { Fail ([string]$_.Exception.Message) 3 }
