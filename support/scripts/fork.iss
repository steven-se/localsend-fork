; What this fork adds to the installer: its own identity, so that winget doesn't replace it with the official app, and updates.
#ifdef ForkVersion
  #define MyAppVersion ForkVersion
#endif
#define MyAppPublisher "steven-se"
#define MyAppURL "https://github.com/steven-se/localsend-fork"

[Setup]
; Installing for the current user lets update.ps1 install updates without asking for admin rights.
PrivilegesRequired=lowest

[Files]
Source: "update.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\update.ps1"" -Register"; Flags: runhidden

[UninstallRun]
Filename: "schtasks.exe"; Parameters: "/delete /tn ""LocalSend Update"" /f"; Flags: runhidden; RunOnceId: "DeleteUpdateTask"

