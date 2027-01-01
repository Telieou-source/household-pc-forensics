# Runs collect.ps1 against stand-ins for the Windows commands. All data is synthetic.
param([string]$Work)
$env:SystemRoot = "$Work"; $env:USERPROFILE = 'C:\Users\sam'; $env:USERNAME = 'sam'; $env:COMPUTERNAME = 'TESTPC'
function global:Get-CimInstance { param($ClassName, $Namespace, [Parameter(Position=0)]$P0)
    switch ("$P0$ClassName") {
        'Win32_OperatingSystem' { [pscustomobject]@{ Caption='Microsoft Windows 11 Home'; BuildNumber='26100'; ProductType=1; LastBootUpTime=[datetime]'2026-12-30' } }
        'AntiVirusProduct' { [pscustomobject]@{ displayName='Windows Defender'; productState=397568 } }
        'FirewallProduct' { }
        'Win32_Service' { [pscustomobject]@{ StartMode='Auto'; State='Running'; Name='Odd'; DisplayName='Odd Service'; PathName="$global:Work/odd svc.exe -run" } }
        'CommandLineEventConsumer' { throw 'Access denied' }
    } }
$global:Work = $Work
function global:Get-MpComputerStatus { [pscustomobject]@{ AMServiceEnabled=$true; AntivirusEnabled=$true; RealTimeProtectionEnabled=$true; IsTamperProtected=$true; AMRunningMode='Normal'; AntivirusSignatureLastUpdated=[datetime]::UtcNow; QuickScanEndTime=$null; FullScanEndTime=$null } }
function global:Get-MpThreat { }
function global:Get-MpPreference { [pscustomobject]@{ ExclusionPath=@('N/A: Must be an administrator to view exclusions'); ExclusionProcess=$null; ExclusionExtension=$null } }
function global:Get-NetFirewallProfile { param($PolicyStore) [pscustomobject]@{ Name='Public'; Enabled='False' } }
function global:Get-HotFix { [pscustomobject]@{ HotFixID='KB1'; InstalledOn=[datetime]'2026-12-10' }; [pscustomobject]@{ HotFixID='KB0'; InstalledOn=$null } }
function global:Get-SmbServerConfiguration { throw 'Access denied' }
function global:Get-LocalUser { [pscustomobject]@{ SID='S-1-5-21-1-2-3-501'; Enabled=$false } }
function global:Get-LocalGroupMember { param($SID) [pscustomobject]@{ Name='TESTPC\sam' } }
function global:Get-DnsClientServerAddress { [pscustomobject]@{ InterfaceAlias='Wi-Fi'; ServerAddresses=@('192.168.1.1') }; [pscustomobject]@{ InterfaceAlias='Loop'; ServerAddresses=@() } }
function global:Get-AuthenticodeSignature { param($LiteralPath) [pscustomobject]@{ Status='NotSigned'; SignerCertificate=$null } }
function global:Get-ScheduledTask { [pscustomobject]@{ TaskPath='\'; TaskName='T1'; State='Ready'; Actions=@([pscustomobject]@{ Execute="$global:Work/odd svc.exe"; Arguments='--password hunter2' }) }; [pscustomobject]@{ TaskPath='\Microsoft\X\'; TaskName='Com'; State='Ready'; Actions=@([pscustomobject]@{ ClassId='x' }) } }
function global:Get-NetTCPConnection { param($State) [pscustomobject]@{ OwningProcess=$PID; LocalPort=50000; LocalAddress='192.168.1.5'; RemoteAddress='8.8.4.4'; RemotePort=443; State='Established' } }
function global:Get-WinEvent { param($FilterHashtable) $e = [Management.Automation.ErrorRecord]::new([Exception]::new('none'), 'NoMatchingEventsFound,X', 'ObjectNotFound', $null); throw $e }
function global:New-Object { param([Parameter(Position=0)]$TypeName, [Parameter(Position=1)]$ArgumentList, $ComObject, $Property)
    if ($ComObject) { return [pscustomobject]@{} }
    if ($TypeName -match 'WindowsPrincipal') { $o=[pscustomobject]@{}; $o | Add-Member ScriptMethod IsInRole { $false }; return $o }
    Microsoft.PowerShell.Utility\New-Object $TypeName $ArgumentList }
function global:Get-Item { param($LiteralPath, $ErrorAction)
    if ($LiteralPath -eq 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run') {
        $o = [pscustomobject]@{}; $o | Add-Member ScriptMethod GetValueNames { ,@('Odd') }; $o | Add-Member ScriptMethod GetValue { "`"$global:Work/odd svc.exe`" /x" }; return $o }
    if ($LiteralPath -like '*StartupApproved\Run' -and $LiteralPath -like 'HKCU*') { $o = [pscustomobject]@{}; $o | Add-Member ScriptMethod GetValue { ,([byte[]](3,0,0,0)) }; return $o } }
function global:Test-Path { param($LiteralPath) $false }
. (Join-Path $PSScriptRoot '../server/collect.ps1')
