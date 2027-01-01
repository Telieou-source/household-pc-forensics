; Windows Firewall: HomeGuard may be reached on private networks only. Windows' own question, answered with Allow, can open public ones too.
; An existing rule keeps its choice (allow or block) and is narrowed to private. Without one, only the sharing and phone ports are allowed.
!macro customInstall
  nsExec::Exec '"$SYSDIR\netsh.exe" advfirewall firewall set rule name="HomeGuard" dir=in program="$INSTDIR\HomeGuard.exe" new profile=private'
  Pop $0
  ${if} $0 != 0
    nsExec::Exec '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="HomeGuard" dir=in action=allow program="$INSTDIR\HomeGuard.exe" protocol=TCP localport=47800,47801 profile=private'
    Pop $0
  ${endif}
!macroend

!macro customUnInstall
  ${ifNot} ${isUpdated}
    nsExec::Exec '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="HomeGuard" dir=in program="$INSTDIR\HomeGuard.exe"'
    Pop $0
  ${endif}
!macroend
