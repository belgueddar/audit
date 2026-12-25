<#
.SYNOPSIS
Registers the AuditCraft Python Gemini Decision Native Messaging host on Windows (hardened ACLs + DPAPI support).
Supports -ConfigureKeyOnly for per-user DPAPI key enrollment without shadowing a -MachineWide HKLM registration.
#>
[CmdletBinding(DefaultParameterSetName = 'Register')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Register')]
    [ValidatePattern('^[a-p]{32}$')]
    [string]$ExtensionId,

    [Parameter(ParameterSetName = 'Register')]
    [string]$DecisionScriptPath,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'ConfigureKeyOnly')]
    [SecureString]$GeminiApiKey,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$ConfigureApiKey,

    [Parameter(Mandatory = $true, ParameterSetName = 'ConfigureKeyOnly')]
    [switch]$ConfigureKeyOnly,

    [Parameter(Mandatory = $true, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$RemoveUserConfig,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'ConfigureKeyOnly')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$')]
    [string]$GeminiModel = "gemini-3.5-flash-lite",

    [Parameter(ParameterSetName = 'Register')]
    [string]$PythonExePath,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$MachineWide
)

$ErrorActionPreference = "Stop"

function Test-IsReparsePoint($Item) {
    return ($null -ne $Item) -and ($Item.Attributes.ToString() -match '\bReparsePoint\b')
}

function Assert-NoReparsePoint([string]$TargetPath) {
    if (Test-Path -LiteralPath $TargetPath) {
        $item = Get-Item -LiteralPath $TargetPath -Force
        if (Test-IsReparsePoint $item) {
            throw "Refusing to install into reparse point / symlinked path: $TargetPath"
        }
    }
}

function Assert-NoReparsePointTree([string]$RootPath) {
    if (-not (Test-Path -LiteralPath $RootPath)) {
        return
    }
    Assert-NoReparsePoint $RootPath
    $pending = @($RootPath)
    while ($pending.Count -gt 0) {
        $dir = $pending[0]
        $pending = if ($pending.Count -gt 1) { @($pending[1..($pending.Count - 1)]) } else { @() }
        foreach ($child in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)) {
            if (Test-IsReparsePoint $child) {
                throw "Refusing to harden directory tree containing reparse point / junction: $($child.FullName)"
            }
            if ($child.PSIsContainer) {
                $pending += $child.FullName
            }
        }
    }
}

function ConvertTo-AsciiSafeJson([string]$JsonText) {
    if ($JsonText -notmatch '[^\x00-\x7F]') {
        return $JsonText
    }
    $parts = foreach ($ch in $JsonText.ToCharArray()) {
        $code = [int]$ch
        if ($code -gt 127) {
            '\u' + ('{0:x4}' -f $code)
        } else {
            $ch
        }
    }
    return (-join $parts)
}

function Write-TextNoBomSafe([string]$Path, [string]$Content, [switch]$AsciiFallback, [switch]$JsonMode) {
    if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
        [System.IO.File]::WriteAllText($Path, $Content, [System.Text.UTF8Encoding]::new($false))
    } elseif ($JsonMode) {
        $asciiJson = ConvertTo-AsciiSafeJson $Content
        Set-Content -LiteralPath $Path -Value $asciiJson -Encoding ASCII -NoNewline
    } elseif ($AsciiFallback) {
        Set-Content -LiteralPath $Path -Value $Content -Encoding ASCII -NoNewline
    } else {
        Set-Content -LiteralPath $Path -Value $Content -Encoding UTF8 -NoNewline
    }
}

function Reset-SafeTargetFile([string]$FilePath) {
    if (Test-Path -LiteralPath $FilePath) {
        Assert-NoReparsePoint $FilePath
        Remove-Item -LiteralPath $FilePath -Force
    }
}

function Test-MachineWideSafePython([string]$CandidatePath) {
    if (-not $CandidatePath -or $CandidatePath -match '^\\\\' -or $CandidatePath -notmatch '^[A-Za-z]:\\' -or -not (Test-Path -LiteralPath $CandidatePath)) {
        return $false
    }
    try {
        $resolved = (Resolve-Path -LiteralPath $CandidatePath).ProviderPath
    } catch {
        return $false
    }
    if ($resolved -match '^\\\\' -or $resolved -notmatch '^[A-Za-z]:\\') {
        return $false
    }
    if ($resolved -match '(?i)\\Users\\' -or $resolved -match '(?i)\\AppData\\') {
        return $false
    }
    if ($env:USERPROFILE -and $resolved.StartsWith($env:USERPROFILE, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }

    $isFullLang = ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage')
    $volumeRoot = (Split-Path -Path $resolved -Qualifier) + '\'
    $pathsToCheck = @()
    $cursor = $resolved
    while ($cursor -and $cursor -ine $volumeRoot) {
        $curItem = Get-Item -LiteralPath $cursor -Force
        if (Test-IsReparsePoint $curItem) {
            return $false
        }
        $pathsToCheck += $cursor
        $next = Split-Path -Path $cursor -Parent
        if (-not $next -or $next -eq $cursor) { break }
        $cursor = $next
    }
    if ($pathsToCheck.Count -eq 0) {
        return $false
    }

    if ($isFullLang) {
        $writeMask = [System.Security.AccessControl.FileSystemRights]::Write `
            -bor [System.Security.AccessControl.FileSystemRights]::Modify `
            -bor [System.Security.AccessControl.FileSystemRights]::FullControl `
            -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership `
            -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions
        $lowPrivSids = @("S-1-5-32-545", "S-1-5-11", "S-1-1-0")
        foreach ($aclPath in $pathsToCheck) {
            try {
                $acl = Get-Acl -LiteralPath $aclPath
                foreach ($rule in $acl.Access) {
                    if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                    if (($rule.FileSystemRights -band $writeMask) -eq 0) { continue }
                    try {
                        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
                        if ($lowPrivSids -contains $sid) { return $false }
                    } catch { }
                }
            } catch {
                return $false
            }
        }
        return $true
    }

    # CLM-safe fallback: require install under Program Files / SystemRoot and check stringified ACLs
    $allowedPrefixes = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:SystemRoot) | Where-Object { $_ }
    $underTrustedRoot = $false
    foreach ($prefix in $allowedPrefixes) {
        if ($resolved -like "$prefix\*") { $underTrustedRoot = $true; break }
    }
    if (-not $underTrustedRoot) {
        return $false
    }
    foreach ($aclPath in $pathsToCheck) {
        try {
            $acl = Get-Acl -LiteralPath $aclPath
            foreach ($rule in $acl.Access) {
                if ($rule.AccessControlType.ToString() -ne 'Allow') { continue }
                if ($rule.FileSystemRights.ToString() -notmatch 'Write|Modify|FullControl|TakeOwnership|ChangePermissions') { continue }
                $idVal = $rule.IdentityReference.Value
                if ($idVal -match '(?i)(^|\\)(Users|Utilisateurs|Benutzer|Usuarios|Authenticated Users|Utilisateurs authentifi[eé]s|Authentifizierte Benutzer|Usuarios autentificados|Everyone|Tout le monde|Jeder|Todos)$|^S-1-5-32-545$|^S-1-5-11$|^S-1-1-0$') {
                    return $false
                }
            }
        } catch {
            return $false
        }
    }
    return $true
}

function Resolve-AsciiSafeExecutablePath([string]$ExePath) {
    if ($ExePath -notmatch '[^\x00-\x7F]') {
        return $ExePath
    }
    # Under CREATE_NO_WINDOW (Chrome Native Messaging), cmd.exe starts in the legacy OEM codepage
    # before chcp 65001 runs; prefer the 8.3 ASCII short path if available on the volume.
    if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
        try {
            if (-not ('OpenCyberWin32Path' -as [type])) {
                Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class OpenCyberWin32Path {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int GetShortPathName(string lpszLongPath, StringBuilder lpszShortPath, int cchBuffer);
}
"@
            }
            $sb = [System.Text.StringBuilder]::new(1024)
            $len = [OpenCyberWin32Path]::GetShortPathName($ExePath, $sb, $sb.Capacity)
            if ($len -gt 0 -and $len -lt $sb.Capacity) {
                $shortPath = $sb.ToString()
                if ($shortPath -and (Test-Path -LiteralPath $shortPath) -and ($shortPath -notmatch '[^\x00-\x7F]')) {
                    return $shortPath
                }
            }
        } catch {
            # Fall back to UTF-8 path + chcp 65001
        }
    }
    return $ExePath
}

function Write-DpapiUserConfig([SecureString]$ApiKey, [string]$Model) {
    if (-not $ApiKey -or $ApiKey.Length -eq 0) {
        throw "Gemini API key was empty; no configuration written."
    }
    # Built-in ConvertFrom-SecureString calls Windows DPAPI (CurrentUser) and works under Constrained Language Mode (CLM).
    $dpapiHex = ConvertFrom-SecureString -SecureString $ApiKey
    if (-not $dpapiHex) {
        throw "Failed to protect Gemini API key via Windows DPAPI."
    }
    $userVendorDir = Join-Path $env:LOCALAPPDATA "OpenCyber"
    $userConfigDir = Join-Path $userVendorDir "Decision"
    Assert-NoReparsePoint $userVendorDir
    Assert-NoReparsePoint $userConfigDir
    New-Item -ItemType Directory -Force -Path $userConfigDir | Out-Null
    Assert-NoReparsePoint $userVendorDir
    Assert-NoReparsePoint $userConfigDir
    $configPath = Join-Path $userConfigDir "config.json"
    $preserved = [ordered]@{}
    if (Test-Path -LiteralPath $configPath) {
        Assert-NoReparsePoint $configPath
        try {
            $existingRaw = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8 -ErrorAction Stop
            if ($existingRaw) {
                $existingObj = $existingRaw | ConvertFrom-Json -ErrorAction Stop
                foreach ($propName in @("apiBaseUrl", "caBundle", "disabled")) {
                    if ($null -ne $existingObj -and ($existingObj.PSObject.Properties.Name -contains $propName)) {
                        $preserved[$propName] = $existingObj.$propName
                    }
                }
            }
        } catch {
            Write-Warning "Existing Decision config.json could not be parsed; writing clean DPAPI configuration."
        }
    }
    Reset-SafeTargetFile $configPath
    $cfgMap = [ordered]@{
        geminiApiKeyDpapiHex = $dpapiHex
        geminiModel          = $Model
    }
    foreach ($k in $preserved.Keys) {
        $cfgMap[$k] = $preserved[$k]
    }
    $cfgJson = ($cfgMap | ConvertTo-Json -Depth 3)
    Write-TextNoBomSafe -Path $configPath -Content $cfgJson -JsonMode
    Write-Host "Stored DPAPI-encrypted Gemini key in: $configPath"
}

if ($ConfigureKeyOnly) {
    if (-not $GeminiApiKey) {
        $GeminiApiKey = Read-Host -Prompt "Enter Gemini API key (input hidden, stored via Windows DPAPI)" -AsSecureString
    }
    if (-not $GeminiApiKey -or $GeminiApiKey.Length -eq 0) {
        throw "No Gemini API key provided."
    }
    Write-DpapiUserConfig -ApiKey $GeminiApiKey -Model $GeminiModel
    Write-Host "Configured per-user DPAPI credentials without modifying Native Messaging registry keys."
    return
}

if ($Uninstall) {
    $hive = if ($MachineWide) { "HKLM:" } else { "HKCU:" }
    foreach ($browser in @("Google\Chrome", "Microsoft\Edge", "BraveSoftware\Brave-Browser")) {
        $key = "$hive\Software\$browser\NativeMessagingHosts\ma.ormvaa.cyberaudit.decision"
        if (Test-Path -LiteralPath $key) {
            Remove-Item -LiteralPath $key -Force
        }
    }
    $targetVendor = if ($MachineWide) { Join-Path $env:ProgramData "OpenCyber" } else { Join-Path $env:LOCALAPPDATA "OpenCyber" }
    $targetDir = Join-Path $targetVendor "Decision"
    foreach ($fileName in @("ma.ormvaa.cyberaudit.decision.json", "opencyber-decision-host.cmd", "opencyber_decision_host.py")) {
        Reset-SafeTargetFile (Join-Path $targetDir $fileName)
    }
    if ($RemoveUserConfig) {
        $userCfg = Join-Path (Join-Path (Join-Path $env:LOCALAPPDATA "OpenCyber") "Decision") "config.json"
        Reset-SafeTargetFile $userCfg
    }
    Write-Host "Uninstalled ma.ormvaa.cyberaudit.decision from $hive"
    return
}

if ($MachineWide -and ($GeminiApiKey -or $ConfigureApiKey)) {
    throw "Do not combine -MachineWide with DPAPI API key enrollment. After -MachineWide registration, each user should run: .\install-decision-native-host.ps1 -ConfigureKeyOnly"
}

if (-not $DecisionScriptPath) {
    $DecisionScriptPath = Join-Path $PSScriptRoot "python\opencyber_decision_host.py"
}
if (-not (Test-Path -LiteralPath $DecisionScriptPath)) {
    throw "Python Decision host script not found: $DecisionScriptPath"
}

$vendorDir = if ($MachineWide) {
    Join-Path $env:ProgramData "OpenCyber"
} else {
    Join-Path $env:LOCALAPPDATA "OpenCyber"
}
$manifestDir = Join-Path $vendorDir "Decision"

Assert-NoReparsePoint $vendorDir
Assert-NoReparsePoint $manifestDir
New-Item -ItemType Directory -Force -Path $manifestDir | Out-Null
Assert-NoReparsePoint $vendorDir
Assert-NoReparsePoint $manifestDir

# Harden ACLs recursively (/T /L) on MachineWide ProgramData directories after verifying no child reparse points exist
if ($MachineWide) {
    Assert-NoReparsePointTree $vendorDir
    foreach ($aclTarget in @($vendorDir, $manifestDir)) {
        & icacls.exe $aclTarget /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /T /C /L | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to harden ACLs on $aclTarget (run PowerShell as Administrator)."
        }
    }
}

# Locate a real Python 3 binary (skip Microsoft Store WindowsApps alias stub; enforce system-wide path under -MachineWide)
$candidateSources = @()
if ($PythonExePath) {
    if (-not (Test-Path -LiteralPath $PythonExePath)) {
        throw "Specified -PythonExePath does not exist: $PythonExePath"
    }
    $candidateSources += (Resolve-Path -LiteralPath $PythonExePath).ProviderPath
} else {
    foreach ($cmd in @(Get-Command python.exe, python3.exe, py.exe -ErrorAction SilentlyContinue)) {
        if ($cmd -and $cmd.Source) {
            $candidateSources += $cmd.Source
        }
    }
}

function Invoke-NativeProbeQuietly([string]$FilePath, [string[]]$Arguments) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $global:LASTEXITCODE = 0
        $out = & $FilePath @Arguments 2>&1 | Out-String
        return [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Output   = $out
        }
    } catch {
        return [pscustomobject]@{
            ExitCode = 1
            Output   = ""
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

$pythonExe = $null
foreach ($src in $candidateSources) {
    if ($src -like "*\Microsoft\WindowsApps\*") {
        continue
    }
    $isPyLauncher = (Split-Path -Path $src -Leaf) -ieq "py.exe"
    $verProbe = if ($isPyLauncher) {
        Invoke-NativeProbeQuietly $src @("-3", "--version")
    } else {
        Invoke-NativeProbeQuietly $src @("--version")
    }
    if ($verProbe.ExitCode -ne 0 -or $verProbe.Output -notmatch 'Python\s+3\.') {
        continue
    }
    if ($MachineWide) {
        if (-not (Test-MachineWideSafePython $src)) {
            continue
        }
        # If py.exe is selected under -MachineWide, resolve and pin the verified machine-wide python.exe directly
        # so runtime user py.ini / HKCU / PY_PYTHON cannot redirect execution to a user-writable interpreter
        if ($isPyLauncher) {
            $pyProbe = Invoke-NativeProbeQuietly $src @("-3", "-c", "import sys; print(sys.executable)")
            $resolvedPy = ($pyProbe.Output -split "`r?`n" | Select-Object -First 1).Trim()
            if ($pyProbe.ExitCode -ne 0 -or -not (Test-MachineWideSafePython $resolvedPy)) {
                continue
            }
            $pythonExe = $resolvedPy
            break
        }
    }
    $pythonExe = $src
    break
}
if (-not $pythonExe) {
    if ($MachineWide) {
        throw "A machine-wide, non-user-writable Python 3 installation is required for -MachineWide (e.g., C:\Program Files\Python3xx\python.exe). Install Python for all users or pass -PythonExePath."
    }
    throw "A working Python 3 executable was not found in PATH (Microsoft Store stub ignored)."
}

$installedScriptPath = Join-Path $manifestDir "opencyber_decision_host.py"
Reset-SafeTargetFile $installedScriptPath
Copy-Item -LiteralPath $DecisionScriptPath -Destination $installedScriptPath -Force

$pythonExeForCmd = Resolve-AsciiSafeExecutablePath $pythonExe
if ($pythonExeForCmd -match '["!&^|<>\r\n]') {
    throw "Refusing to generate batch wrapper with unsafe shell metacharacters in Python executable path."
}
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage' -and $pythonExeForCmd -match '[^\x00-\x7F]') {
    throw "Cannot generate an ASCII-safe .cmd wrapper under Constrained Language Mode for non-ASCII Python path '$pythonExeForCmd'. Install Python under an ASCII path (e.g. C:\Program Files\Python314\python.exe) or pass -PythonExePath."
}
$escapedPythonExe = $pythonExeForCmd -replace '%', '%%'
$pythonFlags = if ((Split-Path -Path $pythonExe -Leaf) -ieq "py.exe") { "-3 -X utf8 -I -u" } else { "-X utf8 -I -u" }
$wrapperPath = Join-Path $manifestDir "opencyber-decision-host.cmd"
Reset-SafeTargetFile $wrapperPath
# Switch cmd.exe to UTF-8 (chcp 65001) and resolve script via %~dp0 so accented/non-ASCII usernames work reliably
$wrapperContent = "@echo off`r`nsetlocal`r`nchcp 65001 >nul 2>nul`r`nset PYTHONUTF8=1`r`nset PYTHONIOENCODING=utf-8`r`n`"$escapedPythonExe`" $pythonFlags `"%~dp0opencyber_decision_host.py`" %*`r`n"
Write-TextNoBomSafe -Path $wrapperPath -Content $wrapperContent -AsciiFallback

$manifestPath = Join-Path $manifestDir "ma.ormvaa.cyberaudit.decision.json"
Reset-SafeTargetFile $manifestPath
$manifestObj = [ordered]@{
    name            = "ma.ormvaa.cyberaudit.decision"
    description     = "AuditCraft Python Gemini Decision Host"
    path            = $wrapperPath
    type            = "stdio"
    allowed_origins = @("chrome-extension://$ExtensionId/")
}
$json = $manifestObj | ConvertTo-Json -Depth 4
Write-TextNoBomSafe -Path $manifestPath -Content $json -JsonMode

if ($ConfigureApiKey -and -not $GeminiApiKey) {
    $GeminiApiKey = Read-Host -Prompt "Enter Gemini API key (input hidden, stored via Windows DPAPI)" -AsSecureString
}

if ($GeminiApiKey -and $GeminiApiKey.Length -gt 0) {
    Write-DpapiUserConfig -ApiKey $GeminiApiKey -Model $GeminiModel
}

# Warn if cmd.exe AutoRun or DisableCMD policies could corrupt/block the .cmd Native Messaging launcher
foreach ($cmdReg in @(
    "HKCU:\Software\Microsoft\Command Processor",
    "HKLM:\Software\Microsoft\Command Processor"
)) {
    $autoRun = (Get-ItemProperty -Path $cmdReg -Name AutoRun -ErrorAction SilentlyContinue).AutoRun
    if ($autoRun) {
        Write-Warning "Detected cmd.exe AutoRun at $cmdReg ('$autoRun'). Any stdout output from AutoRun will break Chrome Native Messaging binary framing."
    }
}
foreach ($sysPol in @(
    "HKCU:\Software\Policies\Microsoft\Windows\System",
    "HKLM:\Software\Policies\Microsoft\Windows\System"
)) {
    $disableCmd = (Get-ItemProperty -Path $sysPol -Name DisableCMD -ErrorAction SilentlyContinue).DisableCMD
    if ($disableCmd -and [int]$disableCmd -ne 0) {
        Write-Warning "Detected DisableCMD=$disableCmd at $sysPol. Chrome cannot launch .cmd Native Messaging hosts while cmd.exe is disabled by policy."
    }
}

$expectedKeyEnrolled = ($null -ne $GeminiApiKey -and $GeminiApiKey.Length -gt 0)

# Smoke-test the installed wrapper over real 4-byte LE stdio framing BEFORE writing browser registry keys
if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {
    $psi = [System.Diagnostics.ProcessStartInfo]::new($wrapperPath)
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $ms = [System.IO.MemoryStream]::new()
        $stdoutTask = $proc.StandardOutput.BaseStream.CopyToAsync($ms)
        $stderrTask = $proc.StandardError.ReadToEndAsync()

        $reqBytes = [System.Text.Encoding]::UTF8.GetBytes('{"action":"PING"}')
        $lenBytes = [System.BitConverter]::GetBytes([int]$reqBytes.Length)
        $proc.StandardInput.BaseStream.Write($lenBytes, 0, 4)
        $proc.StandardInput.BaseStream.Write($reqBytes, 0, $reqBytes.Length)
        $proc.StandardInput.BaseStream.Flush()
        $proc.StandardInput.Close()

        if (-not $proc.WaitForExit(10000)) {
            try { $proc.Kill() } catch { }
            throw "Decision host wrapper PING smoke test timed out."
        }
        [void]$stdoutTask.Wait(3000)
        [void]$stderrTask.Wait(3000)
        $stderrOut = if ($stderrTask.IsCompleted -and -not $stderrTask.IsFaulted) { $stderrTask.Result.Trim() } else { "" }

        if ($proc.ExitCode -ne 0) {
            throw "Decision host wrapper exited with code $($proc.ExitCode). Stderr: $stderrOut"
        }
        $rawOut = $ms.ToArray()
        if ($rawOut.Length -lt 4) {
            throw "Decision host wrapper returned truncated stdout ($($rawOut.Length) bytes). Stderr: $stderrOut"
        }
        $respLen = [System.BitConverter]::ToInt32($rawOut, 0)
        if ($respLen -le 0 -or $rawOut.Length -ne (4 + $respLen)) {
            throw "Decision host wrapper stdout framing corrupted (header length=$respLen, total=$($rawOut.Length)). Check cmd.exe AutoRun. Stderr: $stderrOut"
        }
        $respObj = [System.Text.Encoding]::UTF8.GetString($rawOut, 4, $respLen) | ConvertFrom-Json
        if (-not $respObj.ok -or $respObj.payload.status -ne "PONG") {
            throw "Decision host wrapper PING failed: $($respObj.error)"
        }
        if ($expectedKeyEnrolled -and (-not $respObj.payload.disabled) -and (-not $respObj.payload.geminiConfigured)) {
            throw "Decision host wrapper PING succeeded, but DPAPI credential verification failed (geminiConfigured=false). Stderr: $stderrOut"
        }
    } finally {
        $proc.Dispose()
    }
}

$hive = if ($MachineWide) { "HKLM:" } else { "HKCU:" }
foreach ($browser in @("Google\Chrome", "Microsoft\Edge", "BraveSoftware\Brave-Browser")) {
    if ($MachineWide) {
        $shadowKey = "HKCU:\Software\$browser\NativeMessagingHosts\ma.ormvaa.cyberaudit.decision"
        if (Test-Path -LiteralPath $shadowKey) {
            Write-Warning "Existing per-user HKCU registration at $shadowKey will shadow -MachineWide HKLM for the current user. Run with -Uninstall (without -MachineWide) to remove it."
        }
    }
    $key = "$hive\Software\$browser\NativeMessagingHosts\ma.ormvaa.cyberaudit.decision"
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name "(default)" -Value $manifestPath
}

Write-Host "Registered ma.ormvaa.cyberaudit.decision for extension $ExtensionId"
Write-Host "Launcher : $wrapperPath"
