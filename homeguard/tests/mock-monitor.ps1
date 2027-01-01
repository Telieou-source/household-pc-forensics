# Runs monitor.ps1 for two rounds against stand-ins for the Windows commands. All data is synthetic.
function global:Get-NetTCPConnection { param($State, $ErrorAction)
    [pscustomobject]@{ OwningProcess=4; State='Listen'; LocalAddress='0.0.0.0'; LocalPort=445; RemoteAddress='0.0.0.0'; RemotePort=0 }
    [pscustomobject]@{ OwningProcess=$PID; State='SynSent'; LocalAddress='192.168.1.5'; LocalPort=50000; RemoteAddress='9.9.9.9'; RemotePort=443 } }
function global:Get-AuthenticodeSignature { param($LiteralPath) [pscustomobject]@{ Status='NotSigned'; SignerCertificate=$null } }
function global:Get-DnsClientCache { [pscustomobject]@{ Entry='a.example'; Data='9.9.9.9'; Type=1 }; [pscustomobject]@{ Entry='b.example'; Data='x'; Type=5 } }
& (Join-Path $PSScriptRoot '../server/monitor.ps1') -ParentPid $PID -Every 2 -Ticks 2
