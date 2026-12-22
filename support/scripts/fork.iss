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

[Registry]
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "LocalSendUpdate"; ValueData: "conhost.exe --headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File ""{app}\update.ps1"""; Flags: uninsdeletevalue

