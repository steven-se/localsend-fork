# Installs the latest release of this fork if it is newer. The installer (fork.iss) uses -Register to let this run at every sign-in.
param([switch]$Register)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ($Register) {
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction conhost.exe "--headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    # The app is started again after an update, so it must not get the low default priority of tasks.
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 5
    Register-ScheduledTask 'LocalSend Update' -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
    # Versions up to 1.19.2.101 used a startup entry, which Windows lists as "conhost.exe".
    Remove-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run LocalSendUpdate -ErrorAction SilentlyContinue
    exit
}

$exe = "$PSScriptRoot\localsend_app.exe"
$setup = "$env:TEMP\localsend-update.exe"

# There may be no network yet right after signing in. Without one, the next sign-in tries again.
for ($try = 1; ; $try++) {
    try {
        $release = Invoke-RestMethod https://api.github.com/repos/steven-se/localsend-fork/releases/latest
        break
    } catch {
        if ($try -eq 10) { exit 1 }
        Start-Sleep 30
    }
}

try {
    if ([version]$release.tag_name.TrimStart('v') -le (Get-Item $exe).VersionInfo.FileVersionRaw) { exit }

    $asset = $release.assets | Where-Object name -like '*-windows-x86-64.exe'
    Invoke-WebRequest $asset.browser_download_url -OutFile $setup -UseBasicParsing

    $running = Get-Process localsend_app -ErrorAction SilentlyContinue | Where-Object Path -eq $exe
    foreach ($process in $running) {
        $process.Kill()
        $process.WaitForExit(10000) | Out-Null
    }
    $install = Start-Process $setup '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -Wait -PassThru
    # Not with Start-Process: the app would attach to the console of this script and keep it, and thereby the task, running.
    if ($running) { Invoke-CimMethod Win32_Process Create -Arguments @{ CommandLine = "`"$exe`" --hidden" } | Out-Null }
    if ($install.ExitCode -ne 0) { throw "The installer failed with exit code $($install.ExitCode)." }
    Remove-Item $setup
} catch {
    (New-Object -ComObject WScript.Shell).Popup("LocalSend could not be updated: $_", 0, 'LocalSend', 48) | Out-Null
    exit 1
}
