# Installs the latest release of this fork if it is newer. The installer (fork.iss) lets this run at every sign-in.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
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
    if ($running) { Start-Process $exe --hidden }
    if ($install.ExitCode -ne 0) { throw "The installer failed with exit code $($install.ExitCode)." }
    Remove-Item $setup
} catch {
    (New-Object -ComObject WScript.Shell).Popup("LocalSend could not be updated: $_", 0, 'LocalSend', 48) | Out-Null
    exit 1
}
