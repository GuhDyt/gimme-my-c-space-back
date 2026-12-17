#requires -Version 5.1
<#
    Gimme My C: Space Back
    Safe by default: read-only scan; never deletes anything without review and confirmation.
    Copyright (c) 2026 GuhD - MIT License
#>
param(
    [switch]$NoLaunch
)

$ErrorActionPreference = 'Stop'
$script:GimmeVersion = '1.0.0'

# ----------------------------- Core and safety -----------------------------

function Write-GLog {
    param(
        [string]$LogFile,
        [string]$Message,
        [ValidateSet('INFO','WARN','ERROR','OK','ACTION','DRYRUN')][string]$Level = 'INFO'
    )
    if ([string]::IsNullOrWhiteSpace($LogFile)) { return }
    try {
        $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'), $Level, $Message
        $dir = Split-Path -Parent $LogFile
        if ($dir -and -not [IO.Directory]::Exists($dir)) { [void][IO.Directory]::CreateDirectory($dir) }
        [IO.File]::AppendAllText($LogFile, $line + [Environment]::NewLine, [Text.Encoding]::UTF8)
    } catch { }
}

function Format-Bytes {
    param([int64]$Bytes)
    if ($Bytes -lt 0) { $Bytes = 0 }
    if ($Bytes -ge 1TB) { return ('{0:N2} TB' -f ($Bytes / 1TB)) }
    if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N2} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }
    return ('{0} B' -f $Bytes)
}

function Convert-SizeTextToBytes {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return [int64]0 }
    $clean = $Text.Trim().Replace(',', '.')
    $m = [regex]::Match($clean, '([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B|bytes?)?', 'IgnoreCase')
    if (-not $m.Success) { return [int64]0 }
    $num = 0.0
    [void][double]::TryParse($m.Groups[1].Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$num)
    $unit = $m.Groups[2].Value.ToUpperInvariant()
    $mult = [double]1
    switch -Regex ($unit) {
        '^K' { $mult = 1KB }
        '^M' { $mult = 1MB }
        '^G' { $mult = 1GB }
        '^T' { $mult = 1TB }
        default { $mult = 1 }
    }
    return [int64][Math]::Round($num * $mult)
}

function Get-NormalizedPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    try {
        $full = [IO.Path]::GetFullPath($Path)
        if ($full.Length -gt 3) { $full = $full.TrimEnd('\', '/') }
        return $full
    } catch { return $Path.TrimEnd('\', '/') }
}

function Test-IsPathInside {
    param([string]$Path, [string]$Root, [switch]$AllowEqual)
    $p = Get-NormalizedPath $Path
    $r = Get-NormalizedPath $Root
    if (-not $p -or -not $r) { return $false }
    if ($p.Equals($r, [StringComparison]::OrdinalIgnoreCase)) { return [bool]$AllowEqual }
    $prefix = if ($r.EndsWith('\')) { $r } else { $r + '\' }
    return $p.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function Test-IsReparsePoint {
    param([string]$Path)
    try {
        if (-not [IO.File]::Exists($Path) -and -not [IO.Directory]::Exists($Path)) { return $false }
        $attr = [IO.File]::GetAttributes($Path)
        return (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0)
    } catch { return $true } # when in doubt, treat it as a link and do not follow it
}

function Test-PathHasReparsePoint {
    param([string]$Path)
    $p = Get-NormalizedPath $Path
    while ($p -and $p.Length -ge 3) {
        if (Test-IsReparsePoint $p) { return $true }
        $parent = Split-Path -Parent $p
        if (-not $parent -or $parent -eq $p) { break }
        $p = Get-NormalizedPath $parent
    }
    return $false
}

function Get-KnownUserFolder {
    param([ValidateSet('Downloads','Documents','Desktop','Pictures','Videos','Music')][string]$Name)
    $map = @{
        Downloads = '{374DE290-123F-4565-9164-39C4925E467B}'; Documents = 'Personal'; Desktop = 'Desktop'
        Pictures = 'My Pictures'; Videos = 'My Video'; Music = 'My Music'
    }
    $defaults = @{ Downloads = 'Downloads'; Documents = 'Documents'; Desktop = 'Desktop'; Pictures = 'Pictures'; Videos = 'Videos'; Music = 'Music' }
    $value = $null
    try {
        $key = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -ErrorAction Stop
        $value = $key.PSObject.Properties[$map[$Name]].Value
    } catch { }
    if ([string]::IsNullOrWhiteSpace($value)) { $value = Join-Path $env:USERPROFILE $defaults[$Name] }
    return Get-NormalizedPath ([Environment]::ExpandEnvironmentVariables($value))
}

function Get-ProtectionConfig {
    $sys = if ($env:SystemRoot) { Get-NormalizedPath $env:SystemRoot } else { 'C:\Windows' }
    $pf = if ($env:ProgramFiles) { Get-NormalizedPath $env:ProgramFiles } else { 'C:\Program Files' }
    $pf86 = [Environment]::GetFolderPath('ProgramFilesX86')
    if ([string]::IsNullOrWhiteSpace($pf86)) { $pf86 = 'C:\Program Files (x86)' }
    $pf86 = Get-NormalizedPath $pf86
    $pd = if ($env:ProgramData) { Get-NormalizedPath $env:ProgramData } else { 'C:\ProgramData' }
    $users = Get-NormalizedPath (Join-Path $env:SystemDrive 'Users')
    $profileDir = Get-NormalizedPath $env:USERPROFILE
    $local = Get-NormalizedPath $env:LOCALAPPDATA
    $roaming = Get-NormalizedPath $env:APPDATA
    $personal = @()
    foreach ($n in @('Downloads','Documents','Desktop','Pictures','Videos','Music')) {
        $personal += Get-KnownUserFolder $n
    }
    $critical = @(
        'C:\', $sys, $pf, $pf86, $pd, $users, $profileDir, $local, $roaming, (Join-Path $local 'Low'),
        (Join-Path $profileDir 'OneDrive'), (Join-Path $pd 'GimmeMyCSpaceBack')
    ) + $personal + @(
        (Join-Path $sys 'System32'), (Join-Path $sys 'SysWOW64'), (Join-Path $sys 'WinSxS'),
        (Join-Path $sys 'servicing'), (Join-Path $sys 'Boot'), (Join-Path $sys 'Installer'),
        (Join-Path $sys 'SystemApps'), (Join-Path $sys 'Fonts'), (Join-Path $sys 'assembly'),
        (Join-Path $sys 'Microsoft.NET'), (Join-Path $sys 'Globalization'), (Join-Path $sys 'PolicyDefinitions'),
        (Join-Path $pf 'WindowsApps'), (Join-Path $pf 'Common Files'), (Join-Path $pf86 'Common Files'),
        (Join-Path $pf 'Windows Defender'), (Join-Path $pf 'Windows NT'), (Join-Path $pf 'Internet Explorer'),
        (Join-Path $pf 'Reference Assemblies'), (Join-Path $pf 'dotnet'), (Join-Path $pf 'PowerShell'),
        (Join-Path $pf86 'Windows Kits'), (Join-Path $pf86 'Windows Defender'), (Join-Path $pf86 'Internet Explorer'),
        (Join-Path $pd 'Microsoft'), (Join-Path $pd 'Package Cache'), (Join-Path $pd 'Packages'),
        'C:\$Recycle.Bin', 'C:\System Volume Information', 'C:\Recovery', 'C:\Boot', 'C:\PerfLogs',
        'C:\Documents and Settings', 'C:\MSOCache', 'C:\Config.Msi'
    )
    $forbiddenTrees = @(
        'C:\System Volume Information', 'C:\Recovery', 'C:\Boot', 'C:\Config.Msi',
        (Join-Path $sys 'System32'), (Join-Path $sys 'SysWOW64'), (Join-Path $sys 'WinSxS'),
        (Join-Path $sys 'servicing'), (Join-Path $sys 'Boot'), (Join-Path $sys 'Installer'),
        (Join-Path $sys 'SystemApps'), (Join-Path $sys 'Fonts'), (Join-Path $sys 'assembly'),
        (Join-Path $sys 'Microsoft.NET'), (Join-Path $pf 'WindowsApps'),
        (Join-Path $profileDir '.ssh'), (Join-Path $profileDir '.gnupg'), (Join-Path $profileDir '.aws'),
        (Join-Path $profileDir '.azure'), (Join-Path $profileDir '.kube'), (Join-Path $profileDir '.docker\config.json'),
        (Join-Path $roaming 'Microsoft\Crypto'), (Join-Path $roaming 'Microsoft\Protect'),
        (Join-Path $local 'Microsoft\Credentials'), (Join-Path $local 'Microsoft\Vault'),
        (Join-Path $pd 'GimmeMyCSpaceBack')
    )
    $protectedStore = @(
        (Join-Path $roaming 'Mozilla\Firefox\Profiles'), (Join-Path $local 'Google\Chrome\User Data'),
        (Join-Path $local 'Microsoft\Edge\User Data'), (Join-Path $local 'BraveSoftware\Brave-Browser\User Data'),
        (Join-Path $local 'Vivaldi\User Data'), (Join-Path $local 'Chromium\User Data')
    )
    $seen = @{}
    $critOut = @(); $forbOut = @()
    foreach ($x in $critical) { $n = Get-NormalizedPath $x; if ($n -and -not $seen.ContainsKey($n.ToLowerInvariant())) { $seen[$n.ToLowerInvariant()] = $true; $critOut += $n } }
    $seen = @{}
    foreach ($x in $forbiddenTrees) { $n = Get-NormalizedPath $x; if ($n -and -not $seen.ContainsKey($n.ToLowerInvariant())) { $seen[$n.ToLowerInvariant()] = $true; $forbOut += $n } }
    return [pscustomobject]@{ CriticalPaths = [string[]]$critOut; ForbiddenTrees = [string[]]$forbOut; ProtectedStoreRoots = [string[]]$protectedStore; SystemRoot = $sys; ProgramData = $pd; LocalAppData = $local; RoamingAppData = $roaming; UserProfile = $profileDir; UsersRoot = $users }
}

function Test-PathSafeForRemoval {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$AllowedRoot,
        [object]$Config,
        [switch]$AllowEqualRoot,
        [switch]$AllowContentsRoot
    )
    if (-not $Config) { $Config = Get-ProtectionConfig }
    $p = Get-NormalizedPath $Path
    $r = Get-NormalizedPath $AllowedRoot
    if (-not $p -or -not $r) { return [pscustomobject]@{ Ok = $false; Reason = 'Empty path.' } }
    if ($p -notmatch '^[A-Za-z]:\\') { return [pscustomobject]@{ Ok = $false; Reason = 'Path is not absolute.' } }
    if ($p.Length -le 3) { return [pscustomobject]@{ Ok = $false; Reason = 'A drive root can never be removed.' } }
    if (-not (Test-IsPathInside -Path $p -Root $r -AllowEqual)) { return [pscustomobject]@{ Ok = $false; Reason = 'Path outside the allowed root.' } }
    if ($p.Equals($r, [StringComparison]::OrdinalIgnoreCase)) {
        if ($AllowContentsRoot) {
            # Only allowed to delete the CONTENTS; the root directory itself remains.
        } elseif (-not $AllowEqualRoot) {
            return [pscustomobject]@{ Ok = $false; Reason = 'The allowed root itself cannot be removed.' }
        }
    }
    foreach ($f in $Config.ForbiddenTrees) {
        if (Test-IsPathInside -Path $p -Root $f -AllowEqual) {
            return [pscustomobject]@{ Ok = $false; Reason = "Inside a protected tree: $f" }
        }
    }
    foreach ($c in $Config.CriticalPaths) {
        if ($p.Equals($c, [StringComparison]::OrdinalIgnoreCase)) {
            return [pscustomobject]@{ Ok = $false; Reason = "Protected path: $c" }
        }
        if (Test-IsPathInside -Path $c -Root $p) {
            return [pscustomobject]@{ Ok = $false; Reason = "The path contains a protected item: $c" }
        }
    }
    if (Test-PathHasReparsePoint $p) { return [pscustomobject]@{ Ok = $false; Reason = 'Path contains a junction/symlink (reparse point).' } }
    if (Test-PathHasReparsePoint $r) { return [pscustomobject]@{ Ok = $false; Reason = 'Allowed root contains a junction/symlink (reparse point).' } }
    return [pscustomobject]@{ Ok = $true; Reason = '' }
}

function Get-SafeTreeStats {
    param([string]$Path, [hashtable]$State, [string]$LogFile, [int]$TimeLimitMs = 0, [int]$MaxFiles = 0)
    $bytes = [int64]0; $files = 0; $skipped = 0; $partial = $false
    if (-not [IO.Directory]::Exists($Path)) { return [pscustomobject]@{ Bytes = [int64]0; Files = 0; Skipped = 0; Partial = $false } }
    if (Test-IsReparsePoint $Path) { return [pscustomobject]@{ Bytes = [int64]0; Files = 0; Skipped = 1; Partial = $false } }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push((Get-NormalizedPath $Path))
    while ($stack.Count -gt 0) {
        if ($State -and $State.CancelRequested) { throw [OperationCanceledException]::new('Cancelled by the user.') }
        if ($TimeLimitMs -gt 0 -and $sw.ElapsedMilliseconds -ge $TimeLimitMs) { $partial = $true; break }
        if ($MaxFiles -gt 0 -and $files -ge $MaxFiles) { $partial = $true; break }
        $dir = $stack.Pop()
        try { $entries = [IO.Directory]::GetFileSystemEntries($dir) } catch { $skipped++; continue }
        foreach ($entry in $entries) {
            if ($TimeLimitMs -gt 0 -and $sw.ElapsedMilliseconds -ge $TimeLimitMs) { $partial = $true; break }
            if ($MaxFiles -gt 0 -and $files -ge $MaxFiles) { $partial = $true; break }
            try {
                $attr = [IO.File]::GetAttributes($entry)
                if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $skipped++; continue }
                if (($attr -band [IO.FileAttributes]::Directory) -ne 0) { $stack.Push($entry); continue }
                if (($attr -band [IO.FileAttributes]::Offline) -ne 0) { $skipped++; continue }
                $fi = [IO.FileInfo]::new($entry)
                $bytes += $fi.Length; $files++
            } catch { $skipped++ }
        }
        if ($partial) { break }
    }
    return [pscustomobject]@{ Bytes = $bytes; Files = $files; Skipped = $skipped; Partial = $partial }
}

function Get-SafeDirectories {
    param([string]$Path)
    $out = @()
    if (-not [IO.Directory]::Exists($Path) -or (Test-IsReparsePoint $Path)) { return $out }
    try {
        foreach ($d in [IO.Directory]::GetDirectories($Path)) {
            try {
                $attr = [IO.File]::GetAttributes($d)
                if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $out += $d
            } catch { }
        }
    } catch { }
    return $out
}

function Get-SafeFiles {
    param([string]$Path, [string]$Filter = '*', [int]$OlderThanDays = -1, [switch]$SkipReparse)
    $out = @()
    if (-not [IO.Directory]::Exists($Path) -or (Test-IsReparsePoint $Path)) { return $out }
    try {
        foreach ($f in [IO.Directory]::GetFiles($Path, $Filter)) {
            try {
                $attr = [IO.File]::GetAttributes($f)
                if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                if (($attr -band [IO.FileAttributes]::Offline) -ne 0) { continue }
                $fi = [IO.FileInfo]::new($f)
                if ($OlderThanDays -ge 0 -and $fi.LastWriteTime -gt (Get-Date).AddDays(-$OlderThanDays)) { continue }
                $out += $fi
            } catch { }
        }
    } catch { }
    return $out
}

function Get-FreeSpaceC {
    try { return ([IO.DriveInfo]::new('C')).AvailableFreeSpace } catch { return [int64]0 }
}

function ConvertTo-NormalizedName {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    try {
        $stripped = $Text.Normalize([Text.NormalizationForm]::FormD)
        $sb = New-Object Text.StringBuilder
        foreach ($ch in $stripped.ToCharArray()) {
            $cat = [Globalization.CharUnicodeInfo]::GetUnicodeCategory($ch)
            if ($cat -ne [Globalization.UnicodeCategory]::NonSpacingMark) { [void]$sb.Append($ch) }
        }
        return ($sb.ToString().ToLowerInvariant() -replace '[^a-z0-9]', '')
    } catch { return ($Text.ToLowerInvariant() -replace '[^a-z0-9]', '') }
}

function Get-NameTokens {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $stop = @('microsoft','corporation','corp','inc','ltd','llc','software','technologies','technology','windows','update','updater','driver','drivers','helper','service','services','x64','x86','version','setup','installer','the','and','for','with','plus','free','pro','premium','client','desktop','app','apps','application','program','system','platform','studio','suites','suite','edition','bit','bit','by','of','to','in','on')
    $tokens = @()
    foreach ($t in ($Text.ToLowerInvariant() -split '[^a-z0-9]+')) {
        if ($t.Length -ge 3 -and $t -notmatch '^\d+$' -and $stop -notcontains $t) { $tokens += $t }
    }
    return ($tokens | Select-Object -Unique)
}

function New-ScanItem {
    param(
        [string]$Category, [string]$Name, [string]$Path, [string[]]$Targets = @(), [string]$AllowedRoot = '',
        [int64]$Bytes = 0, [ValidateSet('Yes','With care','No')][string]$CanDelete,
        [ValidateSet('Low','Medium','High')][string]$Risk, [string]$What, [string]$Consequence, [string]$Recoverable,
        [string]$Certainty = 'N/A', [string]$Reason = '',
        [ValidateSet('DeleteFolderContents','DeletePath','DeleteFiles','QuarantinePaths','DismCleanup','DisableHibernate','EmptyRecycleBin','OpenDiskCleanup','DockerPrune','None')][string]$Action = 'DeletePath',
        [bool]$PreselectRequested = $false, [bool]$Irreversible = $false, [string]$ExtraInfo = ''
    )
    $riskOrder = @{ 'Low' = 1; 'Medium' = 2; 'High' = 3 }[$Risk]
    $blocked = ($CanDelete -eq 'No') -or ($Action -eq 'None')
    $canSelect = -not $blocked
    $preselect = $PreselectRequested -and $CanDelete -eq 'Yes' -and $Risk -eq 'Low' -and $canSelect
    return [pscustomobject]@{
        Id = [guid]::NewGuid().ToString('N'); Category = $Category; Name = $Name; Path = $Path; Targets = [string[]]$Targets
        AllowedRoot = $AllowedRoot; Bytes = $Bytes; SizeBytes = $Bytes; SizeText = (Format-Bytes $Bytes)
        CanDelete = $CanDelete; Risk = $Risk; RiskOrder = $riskOrder; What = $What; Consequence = $Consequence
        Recoverable = $Recoverable; Certainty = $Certainty; Reason = $Reason; Action = $Action
        Preselect = $preselect; Selected = $preselect; CanSelect = $canSelect; Irreversible = $Irreversible; ExtraInfo = $ExtraInfo
    }
}

function Set-JobProgress {
    param([hashtable]$State, [double]$Percent, [string]$Status)
    if ($Percent -lt 0) { $Percent = 0 }
    if ($Percent -gt 100) { $Percent = 100 }
    if ($State) { $State.Progress = $Percent; if ($Status) { $State.Status = $Status } }
}

function Assert-NotCancelled {
    param([hashtable]$State)
    if ($State -and $State.CancelRequested) { throw [OperationCanceledException]::new('Cancelled by the user.') }
}

function Invoke-ExternalProcess {
    param([string]$FilePath, [string]$Arguments, [int]$TimeoutSeconds = 300, [hashtable]$State, [string]$StatusPrefix = '')
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath; $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = New-Object Diagnostics.Process
    $p.StartInfo = $psi
    $killTree = {
        param($Proc)
        if (-not $Proc) { return }
        try { & taskkill.exe /PID $Proc.Id /T /F 2>$null | Out-Null } catch { }
        try { if (-not $Proc.HasExited) { $Proc.Kill() } } catch { }
    }
    try {
        [void]$p.Start()
        $out = New-Object Text.StringBuilder
        $errTask = $p.StandardError.ReadToEndAsync()
        $lineTask = $p.StandardOutput.ReadLineAsync()
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $cancelled = $false; $timedOut = $false; $lastUi = -1.0
        while (-not $p.HasExited) {
            if ($State -and $State.CancelRequested) { $cancelled = $true; & $killTree $p; break }
            if ($sw.Elapsed.TotalSeconds -ge $TimeoutSeconds) { $timedOut = $true; & $killTree $p; break }
            if ($lineTask -and $lineTask.IsCompleted) {
                $line = $null
                try { $line = $lineTask.Result } catch { }
                if ($null -ne $line) {
                    [void]$out.AppendLine($line)
                    $lineTask = $p.StandardOutput.ReadLineAsync()
                } else { $lineTask = $null }
            }
            if ($State -and ($sw.Elapsed.TotalSeconds - $lastUi) -ge 1.0) {
                $lastUi = $sw.Elapsed.TotalSeconds
                $tail = ''
                try {
                    $all = $out.ToString().TrimEnd()
                    if ($all) {
                        $lines = @($all -split "`r?`n" | Where-Object { $_.Trim() })
                        if ($lines.Count -gt 0) { $tail = $lines[$lines.Count - 1].Trim() }
                    }
                } catch { }
                if ($tail.Length -gt 120) { $tail = $tail.Substring(0, 120) + '...' }
                $prefix = if ($StatusPrefix) { $StatusPrefix } else { [IO.Path]::GetFileNameWithoutExtension($FilePath) }
                $msg = '{0} — {1:N0}s of {2}s' -f $prefix, $sw.Elapsed.TotalSeconds, $TimeoutSeconds
                if ($tail) { $msg += ': ' + $tail }
                Set-JobProgress -State $State -Status $msg
            }
            Start-Sleep -Milliseconds 120
        }
        try { [void]$p.WaitForExit(3000) } catch { }
        try {
            if ($lineTask) {
                if ($lineTask.Wait(2000) -and $null -ne $lineTask.Result) { [void]$out.AppendLine($lineTask.Result) }
            }
        } catch { }
        try { [void]$out.Append($p.StandardOutput.ReadToEnd()) } catch { }
        $stderr = ''
        try { if ($errTask.Wait(2000)) { $stderr = $errTask.Result } } catch { }
        $code = -1
        try { if ($p.HasExited) { $code = $p.ExitCode } } catch { }
        return [pscustomobject]@{ ExitCode = $code; StdOut = $out.ToString(); StdErr = $stderr; TimedOut = $timedOut; Cancelled = $cancelled; ElapsedSeconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1) }
    } catch {
        return [pscustomobject]@{ ExitCode = -1; StdOut = ''; StdErr = $_.Exception.Message; TimedOut = $false; Cancelled = $false; ElapsedSeconds = 0 }
    } finally { try { $p.Dispose() } catch { } }
}

# ----------------------------- Scanner (read-only) -----------------------------

function Get-TargetsStats {
    param([string[]]$Targets, [hashtable]$State, [string]$LogFile)
    $bytes = [int64]0; $files = 0; $skipped = 0; $valid = @()
    foreach ($t in $Targets) {
        if ([string]::IsNullOrWhiteSpace($t)) { continue }
        if ([IO.Directory]::Exists($t)) {
            $s = Get-SafeTreeStats -Path $t -State $State -LogFile $LogFile
            $bytes += $s.Bytes; $files += $s.Files; $skipped += $s.Skipped; $valid += $t
        } elseif ([IO.File]::Exists($t)) {
            try { $fi = [IO.FileInfo]::new($t); if (-not (Test-IsReparsePoint $t)) { $bytes += $fi.Length; $files++; $valid += $t } } catch { $skipped++ }
        }
    }
    return [pscustomobject]@{ Bytes = $bytes; Files = $files; Skipped = $skipped; Targets = [string[]]$valid }
}

function New-CacheFolderItem {
    param([string]$Category, [string]$Name, [string[]]$Targets, [string]$AllowedRoot, [string]$What, [string]$Consequence, [string]$Recoverable,
          [string]$Certainty = 'High', [string]$Reason = '', [hashtable]$State, [string]$LogFile, [bool]$Preselect = $true,
          [ValidateSet('Yes','With care','No')][string]$CanDelete = 'Yes', [ValidateSet('Low','Medium','High')][string]$Risk = 'Low',
          [string]$Action = 'DeleteFolderContents', [string]$PathDisplay = '', [bool]$Irreversible = $false)
    $targets = @($Targets | Where-Object { $_ -and [IO.Directory]::Exists($_) -and -not (Test-IsReparsePoint $_) })
    if ($targets.Count -eq 0) { return $null }
    $st = Get-TargetsStats -Targets $targets -State $State -LogFile $LogFile
    if ($st.Bytes -le 0) { return $null }
    $display = $PathDisplay
    if (-not $display) {
        $display = $targets[0]
        if ($targets.Count -gt 1) { $display = $targets[0] + ' (+' + ($targets.Count - 1) + ' folder(s))' }
    }
    return New-ScanItem -Category $Category -Name $Name -Path $display -Targets $st.Targets -AllowedRoot $AllowedRoot -Bytes $st.Bytes `
        -CanDelete $CanDelete -Risk $Risk -What $What -Consequence $Consequence -Recoverable $Recoverable -Certainty $Certainty -Reason $Reason `
        -Action $Action -PreselectRequested $Preselect -Irreversible $Irreversible
}

function New-FileListItem {
    param([string]$Category, [string]$Name, [string]$PathDisplay, [string[]]$Targets, [string]$AllowedRoot, [string]$What, [string]$Consequence, [string]$Recoverable,
          [ValidateSet('Yes','With care','No')][string]$CanDelete, [ValidateSet('Low','Medium','High')][string]$Risk,
          [string]$Certainty = 'High', [string]$Reason = '', [string]$Action = 'DeleteFiles', [bool]$Preselect = $false, [bool]$Irreversible = $false, [string]$ExtraInfo = '')
    $valid = @(); $bytes = [int64]0
    foreach ($t in $Targets) {
        if ($t -and [IO.File]::Exists($t) -and -not (Test-IsReparsePoint $t)) {
            try { $valid += $t; $bytes += ([IO.FileInfo]::new($t)).Length } catch { }
        }
    }
    if ($valid.Count -eq 0 -or $bytes -le 0) { return $null }
    return New-ScanItem -Category $Category -Name $Name -Path $PathDisplay -Targets $valid -AllowedRoot $AllowedRoot -Bytes $bytes `
        -CanDelete $CanDelete -Risk $Risk -What $What -Consequence $Consequence -Recoverable $Recoverable -Certainty $Certainty -Reason $Reason `
        -Action $Action -PreselectRequested $Preselect -Irreversible $Irreversible -ExtraInfo $ExtraInfo
}

function Invoke-ScanTemps {
    param([hashtable]$State, [string]$LogFile)
    $items = @()
    $cfg = Get-ProtectionConfig
    $sysTemp = Join-Path $cfg.SystemRoot 'Temp'
    $userTemp = if ($env:TEMP) { Get-NormalizedPath $env:TEMP } else { Join-Path $cfg.LocalAppData 'Temp' }

    $it = New-CacheFolderItem -Category 'Temporary files & thumbnails' -Name 'User temporary files' -Targets @($userTemp) -AllowedRoot $userTemp -State $State -LogFile $LogFile `
        -What 'Temporary files created by installers, browsers and applications in the TEMP folder of your profile.' `
        -Consequence 'Open applications may recreate temporary files or have files in use that are ignored. No personal documents are targeted here.' `
        -Recoverable 'No - disposable temporary files.' -Reason 'Contents of %TEMP% (read-only during the scan).'
    if ($it) { $items += $it }

    $it = New-CacheFolderItem -Category 'Temporary files & thumbnails' -Name 'System temporary files' -Targets @($sysTemp) -AllowedRoot $sysTemp -State $State -LogFile $LogFile `
        -What 'Temporary files from Windows installations and services in C:\Windows\Temp.' `
        -Consequence 'Installers or running services may have files in use; those files will be ignored.' `
        -Recoverable 'No - system temporary files.' -Reason 'Contents of C:\Windows\Temp.'
    if ($it) { $items += $it }

    $explorerDir = Join-Path $cfg.LocalAppData 'Microsoft\Windows\Explorer'
    if ([IO.Directory]::Exists($explorerDir) -and -not (Test-IsReparsePoint $explorerDir)) {
        $thumbs = @(Get-SafeFiles -Path $explorerDir -Filter 'thumbcache_*.db')
        $targets = @($thumbs | ForEach-Object { $_.FullName })
        $it = New-FileListItem -Category 'Temporary files & thumbnails' -Name 'Explorer thumbnails (thumbcache)' -PathDisplay (Join-Path $explorerDir 'thumbcache_*.db') -Targets $targets -AllowedRoot $explorerDir `
            -What 'Thumbnail cache for images, videos and documents displayed by File Explorer.' `
            -Consequence 'Thumbnails will be generated again when folders are opened. Files locked by Explorer are ignored.' `
            -Recoverable 'No - cache recreated automatically.' -CanDelete 'Yes' -Risk 'Low' -Preselect $true -Reason "$($thumbs.Count) thumbcache_*.db file(s); iconcache is not touched." -Action 'DeleteFiles'
        if ($it) { $items += $it }
    }
    Write-GLog $LogFile "Temps/thumbnails: $($items.Count) item(s)."
    return $items
}

function Invoke-ScanLogsAndDumps {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $cfg = Get-ProtectionConfig
    $werUser = Join-Path $cfg.LocalAppData 'Microsoft\Windows\WER'
    $werUserTargets = @((Join-Path $werUser 'ReportArchive'), (Join-Path $werUser 'ReportQueue'), (Join-Path $werUser 'Temp'))
    $it = New-CacheFolderItem -Category 'Logs & dumps' -Name 'User error reports (WER)' -Targets $werUserTargets -AllowedRoot $werUser -State $State -LogFile $LogFile `
        -What 'Windows Error Reporting reports and queues generated by application crashes in your user profile.' `
        -Consequence 'Old crash reports will no longer be available for analysis; new reports are still created.' `
        -Recoverable 'No - diagnostic reports.' -Reason 'ReportArchive, ReportQueue and Temp folders of the user WER.'
    if ($it) { $items += $it }

    $werSys = Join-Path $cfg.ProgramData 'Microsoft\Windows\WER'
    $werSysTargets = @((Join-Path $werSys 'ReportArchive'), (Join-Path $werSys 'ReportQueue'), (Join-Path $werSys 'Temp'))
    $it = New-CacheFolderItem -Category 'Logs & dumps' -Name 'System error reports (WER)' -Targets $werSysTargets -AllowedRoot $werSys -State $State -LogFile $LogFile `
        -What 'Windows Error Reporting error reports in ProgramData.' `
        -Consequence 'System crash reports will no longer be available for analysis; files in use are ignored.' `
        -Recoverable 'No - diagnostic reports.' -Reason 'ReportArchive, ReportQueue and Temp folders of the system WER.'
    if ($it) { $items += $it }

    $crash = Join-Path $cfg.LocalAppData 'CrashDumps'
    $it = New-CacheFolderItem -Category 'Logs & dumps' -Name 'User application dumps (CrashDumps)' -Targets @($crash) -AllowedRoot $crash -State $State -LogFile $LogFile `
        -What '.dmp files from application crashes in your profile, used for debugging.' `
        -Consequence 'Old dumps can no longer be analyzed; new dumps will be created on future crashes.' `
        -Recoverable 'No - diagnostic files.' -Reason 'Contents of %LOCALAPPDATA%\CrashDumps.'
    if ($it) { $items += $it }

    foreach ($spec in @(
        @{ Name = 'Windows minidumps (C:\Windows\Minidump)'; Dir = (Join-Path $cfg.SystemRoot 'Minidump'); Reason = 'Blue screen dumps in C:\Windows\Minidump.' },
        @{ Name = 'Live kernel dumps (LiveKernelReports)'; Dir = (Join-Path $cfg.SystemRoot 'LiveKernelReports'); Reason = 'Driver crash dumps in C:\Windows\LiveKernelReports.' }
    )) {
        $it = New-CacheFolderItem -Category 'Logs & dumps' -Name $spec.Name -Targets @($spec.Dir) -AllowedRoot $spec.Dir -State $State -LogFile $LogFile `
            -What 'System crash dumps used for advanced blue screen/driver diagnostics.' `
            -Consequence 'You will not be able to send these dumps for analysis of past crashes; keep them if you are investigating a current issue.' `
            -Recoverable 'No - diagnostic files.' -Reason $spec.Reason -Preselect $false -CanDelete 'With care' -Risk 'Medium'
        if ($it) { $items += $it }
    }

    $memDmp = Join-Path $cfg.SystemRoot 'MEMORY.DMP'
    if ([IO.File]::Exists($memDmp) -and -not (Test-IsReparsePoint $memDmp)) {
        $it = New-FileListItem -Category 'Logs & dumps' -Name 'Full memory dump (MEMORY.DMP)' -PathDisplay $memDmp -Targets @($memDmp) -AllowedRoot $cfg.SystemRoot `
            -What 'Full memory dump generated after a blue screen, usually very large.' `
            -Consequence 'The full dump will no longer be available for support; keep it if you are investigating a current crash.' `
            -Recoverable 'No - diagnostic file.' -CanDelete 'With care' -Risk 'Medium' -Reason 'File C:\Windows\MEMORY.DMP present.' -Action 'DeleteFiles'
        if ($it) { $items += $it }
    }

    $logsRoot = Join-Path $cfg.SystemRoot 'Logs'
    $logFiles = @()
    $cbsDir = Join-Path $logsRoot 'CBS'
    if ([IO.Directory]::Exists($cbsDir)) { $logFiles += @(Get-SafeFiles -Path $cbsDir -Filter 'CbsPersist_*.log') }
    $dismDir = Join-Path $logsRoot 'DISM'
    if ([IO.Directory]::Exists($dismDir)) { $logFiles += @(Get-SafeFiles -Path $dismDir -Filter '*.log' -OlderThanDays 7) }
    $it = New-FileListItem -Category 'Logs & dumps' -Name 'Old Windows servicing logs (CBS/DISM)' -PathDisplay (Join-Path $logsRoot 'CBS + DISM') -Targets @($logFiles | ForEach-Object { $_.FullName }) -AllowedRoot $logsRoot `
        -What 'Rolling Windows servicing logs (CbsPersist) and DISM logs older than 7 days.' `
        -Consequence 'Historical servicing logs will no longer be available; current logs in use are ignored.' `
        -Recoverable 'No - logs.' -CanDelete 'Yes' -Risk 'Low' -Preselect $true -Reason "$($logFiles.Count) old log file(s) found." -Action 'DeleteFiles'
    if ($it) { $items += $it }

    Write-GLog $LogFile "Logs/dumps: $($items.Count) item(s)."
    return $items
}

function Invoke-ScanBrowserCaches {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $cfg = Get-ProtectionConfig
    $specs = @(
        @{ Name = 'Google Chrome'; Root = (Join-Path $cfg.LocalAppData 'Google\Chrome\User Data') },
        @{ Name = 'Microsoft Edge'; Root = (Join-Path $cfg.LocalAppData 'Microsoft\Edge\User Data') },
        @{ Name = 'Brave'; Root = (Join-Path $cfg.LocalAppData 'BraveSoftware\Brave-Browser\User Data') },
        @{ Name = 'Vivaldi'; Root = (Join-Path $cfg.LocalAppData 'Vivaldi\User Data') },
        @{ Name = 'Chromium'; Root = (Join-Path $cfg.LocalAppData 'Chromium\User Data') }
    )
    foreach ($spec in $specs) {
        Assert-NotCancelled $State
        if (-not [IO.Directory]::Exists($spec.Root) -or (Test-IsReparsePoint $spec.Root)) { continue }
        foreach ($profile in @(Get-SafeDirectories $spec.Root)) {
            $leaf = Split-Path -Leaf $profile
            if ($leaf -ne 'Default' -and $leaf -notlike 'Profile *') { continue }
            $cacheBase = Join-Path $profile 'Cache'
            $targets = @()
            if ([IO.Directory]::Exists((Join-Path $cacheBase 'Cache_Data'))) { $targets += (Join-Path $cacheBase 'Cache_Data') }
            elseif ([IO.Directory]::Exists($cacheBase)) { $targets += $cacheBase }
            foreach ($rel in @('Code Cache', 'GPUCache')) {
                $p = Join-Path $profile $rel
                if ([IO.Directory]::Exists($p)) { $targets += $p }
            }
            $it = New-CacheFolderItem -Category 'Browser caches' -Name ("$($spec.Name) cache - $leaf") -Targets $targets -AllowedRoot $spec.Root -State $State -LogFile $LogFile `
                -What 'Browser cache folders only (Cache_Data, Code Cache, GPUCache). Passwords, cookies, history, bookmarks and profiles are NOT touched.' `
                -Consequence 'Sites may load more slowly on the next visit until the cache is rebuilt. Sessions, passwords, cookies and history remain intact.' `
                -Recoverable 'No - cache rebuilt by the browser.' -Reason "Profile $leaf; targets limited to Cache_Data, Code Cache and GPUCache." -PathDisplay (Join-Path $cacheBase 'Cache_Data (+ Code Cache/GPUCache)')
            if ($it) { $items += $it }
        }
    }
    $ffRoot = Join-Path $cfg.LocalAppData 'Mozilla\Firefox\Profiles'
    if ([IO.Directory]::Exists($ffRoot) -and -not (Test-IsReparsePoint $ffRoot)) {
        foreach ($profile in @(Get-SafeDirectories $ffRoot)) {
            Assert-NotCancelled $State
            $cache2 = Join-Path $profile 'cache2'
            $it = New-CacheFolderItem -Category 'Browser caches' -Name ("Mozilla Firefox cache - $(Split-Path -Leaf $profile)") -Targets @($cache2) -AllowedRoot $ffRoot -State $State -LogFile $LogFile `
                -What 'Only the cache2 folder of the Firefox profile. Passwords, cookies (cookies.sqlite), history (places.sqlite) and bookmarks are NOT touched.' `
                -Consequence 'Pages may load more slowly until the cache is rebuilt; logins, cookies and history remain intact.' `
                -Recoverable 'No - cache rebuilt by Firefox.' -Reason 'cache2 folder located inside Profiles; no other file in the profile is targeted.'
            if ($it) { $items += $it }
        }
    }
    Write-GLog $LogFile "Browser caches: $($items.Count) item(s)."
    return $items
}

function Invoke-ScanAppAndLauncherCaches {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $cfg = Get-ProtectionConfig
    $pf86 = Get-NormalizedPath ([Environment]::GetFolderPath('ProgramFilesX86'))
    $specs = @(
        @{ App = 'Discord'; Paths = @((Join-Path $cfg.RoamingAppData 'discord\Cache'), (Join-Path $cfg.RoamingAppData 'discord\Code Cache'), (Join-Path $cfg.RoamingAppData 'discord\GPUCache')); What = 'Discord interface caches (cache, code cache and GPU cache).' },
        @{ App = 'Slack'; Paths = @((Join-Path $cfg.RoamingAppData 'Slack\Cache'), (Join-Path $cfg.RoamingAppData 'Slack\Code Cache'), (Join-Path $cfg.RoamingAppData 'Slack\GPUCache')); What = 'Slack interface caches.' },
        @{ App = 'Microsoft Teams (classic)'; Paths = @((Join-Path $cfg.RoamingAppData 'Microsoft\Teams\Cache'), (Join-Path $cfg.RoamingAppData 'Microsoft\Teams\Code Cache'), (Join-Path $cfg.RoamingAppData 'Microsoft\Teams\GPUCache')); What = 'Classic Microsoft Teams interface caches.' },
        @{ App = 'Zoom'; Paths = @((Join-Path $cfg.RoamingAppData 'Zoom\data\Cache'), (Join-Path $cfg.RoamingAppData 'Zoom\data\Code Cache'), (Join-Path $cfg.RoamingAppData 'Zoom\data\GPUCache')); What = 'Zoom interface caches.' },
        @{ App = 'Spotify'; Paths = @((Join-Path $cfg.LocalAppData 'Spotify\Storage')); What = 'Spotify song/art cache; offline songs may need to be downloaded again.' },
        @{ App = 'Steam (htmlcache)'; Paths = @((Join-Path $cfg.LocalAppData 'Steam\htmlcache')); What = 'Internal browser cache of the Steam client; does not include games, saves or credentials.' },
        @{ App = 'Steam (httpcache)'; Paths = @((Join-Path $pf86 'Steam\appcache\httpcache')); What = 'Steam client HTTP cache; does not include games, saves or credentials.' },
        @{ App = 'Epic Games Launcher'; Paths = @((Join-Path $cfg.LocalAppData 'EpicGamesLauncher\Saved\webcache')); What = 'Epic Games Launcher web cache; does not include games or saves.' },
        @{ App = 'Battle.net'; Paths = @((Join-Path $cfg.LocalAppData 'Battle.net\Cache'), (Join-Path $cfg.RoamingAppData 'Battle.net\Cache')); What = 'Battle.net client cache; does not include games or credentials.' },
        @{ App = 'EA app'; Paths = @((Join-Path $cfg.LocalAppData 'Electronic Arts\EA Desktop\Cache')); What = 'EA app client cache; does not include games or credentials.' }
    )
    foreach ($spec in $specs) {
        Assert-NotCancelled $State
        $targets = @($spec.Paths | Where-Object { $_ -and [IO.Directory]::Exists($_) -and -not (Test-IsReparsePoint $_) })
        if ($targets.Count -eq 0) { continue }
        foreach ($root in $spec.Paths) {
            if (-not ($targets -contains $root)) { continue }
            $parent = Split-Path -Parent $root
            $it = New-CacheFolderItem -Category 'App & launcher caches' -Name ("$($spec.App) cache - $(Split-Path -Leaf $root)") -Targets @($root) -AllowedRoot $parent -State $State -LogFile $LogFile `
                -What $spec.What -Consequence 'The application/launcher may download this data again on the next start; settings, accounts, passwords, games and saves are not part of the target.' `
                -Recoverable 'No - cache rebuilt by the application.' -Reason "Known cache folder: $root"
            if ($it) { $items += $it }
        }
    }
    Write-GLog $LogFile "App/launcher caches: $($items.Count) item(s)."
    return $items
}

function Invoke-ScanGpuCaches {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $cfg = Get-ProtectionConfig
    $d3d = Join-Path $cfg.LocalAppData 'D3DSCache'
    $it = New-CacheFolderItem -Category 'GPU driver caches' -Name 'DirectX shader cache (D3DSCache)' -Targets @($d3d) -AllowedRoot $d3d -State $State -LogFile $LogFile `
        -What 'DirectX shader cache shared by games and applications.' `
        -Consequence 'Games may compile shaders again on the next launch, being slower only on the first run.' `
        -Recoverable 'No - cache rebuilt by DirectX.' -Reason 'Folder %LOCALAPPDATA%\D3DSCache.'
    if ($it) { $items += $it }
    $specs = @(
        @{ Vendor = 'NVIDIA'; Paths = @((Join-Path $cfg.LocalAppData 'NVIDIA\DXCache'), (Join-Path $cfg.LocalAppData 'NVIDIA\GLCache'), (Join-Path $cfg.LocalAppData 'NVIDIA Corporation\NV_Cache')); What = 'NVIDIA OpenGL/DirectX shader caches.' },
        @{ Vendor = 'AMD'; Paths = @((Join-Path $cfg.LocalAppData 'AMD\DxCache'), (Join-Path $cfg.LocalAppData 'AMD\GLCache'), (Join-Path $cfg.LocalAppData 'AMD\VkCache')); What = 'AMD DirectX/OpenGL/Vulkan shader caches.' },
        @{ Vendor = 'Intel'; Paths = @((Join-Path $cfg.LocalAppData 'Intel\ShaderCache'), (Join-Path $cfg.LocalAppData 'Intel\GLCache')); What = 'Intel shader caches.' }
    )
    foreach ($spec in $specs) {
        foreach ($root in $spec.Paths) {
            Assert-NotCancelled $State
            $parent = Split-Path -Parent $root
            $it = New-CacheFolderItem -Category 'GPU driver caches' -Name ("$($spec.Vendor) shader cache - $(Split-Path -Leaf $root)") -Targets @($root) -AllowedRoot $parent -State $State -LogFile $LogFile `
                -What $spec.What -Consequence 'Games may be slower on first launch while shaders are recompiled; no driver or setting is removed.' `
                -Recoverable 'No - cache rebuilt by the driver.' -Reason "Known shader cache folder: $root"
            if ($it) { $items += $it }
        }
    }
    Write-GLog $LogFile "GPU caches: $($items.Count) item(s)."
    return $items
}

function Invoke-ScanWindowsUpdate {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $cfg = Get-ProtectionConfig
    $wu = Join-Path $cfg.SystemRoot 'SoftwareDistribution\Download'
    $it = New-CacheFolderItem -Category 'Windows Update & Delivery Optimization' -Name 'Windows Update download cache' -Targets @($wu) -AllowedRoot $wu -State $State -LogFile $LogFile `
        -What 'Updates already downloaded in C:\Windows\SoftwareDistribution\Download.' `
        -Consequence 'Pending updates may be downloaded again by Windows Update; already installed updates are not removed. Files in use are ignored.' `
        -Recoverable 'No - Windows Update cache.' -Reason 'Contents of SoftwareDistribution\Download; the service is not stopped.'
    if ($it) { $items += $it }
    $doCache = Join-Path $cfg.SystemRoot 'ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache'
    $it = New-CacheFolderItem -Category 'Windows Update & Delivery Optimization' -Name 'Delivery Optimization cache' -Targets @($doCache) -AllowedRoot $doCache -State $State -LogFile $LogFile `
        -What 'Peer-to-peer download cache of Delivery Optimization.' `
        -Consequence 'Windows may download parts of updates again; files in use are ignored.' `
        -Recoverable 'No - delivery cache.' -Reason 'Delivery Optimization cache of the NetworkService service.'
    if ($it) { $items += $it }
    Write-GLog $LogFile "Windows Update/DO: $($items.Count) item(s)."
    return $items
}

function Invoke-ScanWindowsOldAndRecycleBin {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $cfg = Get-ProtectionConfig
    $old = Join-Path $env:SystemDrive 'Windows.old'
    if ([IO.Directory]::Exists($old) -and -not (Test-IsReparsePoint $old)) {
        Set-JobProgress -State $State -Percent -1 -Status 'Measuring Windows.old (may take a while)...'
        $st = Get-SafeTreeStats -Path $old -State $State -LogFile $LogFile
        $items += New-ScanItem -Category 'Windows.old & Recycle Bin' -Name 'Previous Windows installation (Windows.old)' -Path $old -Targets @() -AllowedRoot '' -Bytes $st.Bytes `
            -CanDelete 'With care' -Risk 'Medium' -What 'Copy of the previous Windows installation, with old files and the possibility of rollback.' `
            -Consequence 'The official Windows Disk Cleanup will be opened. Select "Previous Windows installations" and confirm IN THE OFFICIAL TOOL. This utility does not delete Windows.old directly.' `
            -Recoverable 'No - once removed, it is not possible to go back to the previous Windows installation.' -Certainty 'High' -Reason 'Folder C:\Windows.old present.' `
            -Action 'OpenDiskCleanup' -PreselectRequested $false -Irreversible $true -ExtraInfo 'Hands off to the official tool; no file is deleted by the utility.'
    }
    $rb = Join-Path $env:SystemDrive '$Recycle.Bin'
    if ([IO.Directory]::Exists($rb)) {
        $st = Get-SafeTreeStats -Path $rb -State $State -LogFile $LogFile
        if ($st.Bytes -gt 0) {
            $items += New-ScanItem -Category 'Windows.old & Recycle Bin' -Name 'Empty the C: Recycle Bin' -Path $rb -Targets @() -AllowedRoot '' -Bytes $st.Bytes `
                -CanDelete 'With care' -Risk 'High' -What 'Current contents of the C: drive Recycle Bin.' `
                -Consequence 'Items that were ALREADY in the Recycle Bin will be permanently deleted. This action runs BEFORE any new item is moved to quarantine and cannot be undone.' `
                -Recoverable 'No - permanent deletion.' -Certainty 'High' -Reason "Content detected in $rb (size may vary due to permissions)." `
                -Action 'EmptyRecycleBin' -PreselectRequested $false -Irreversible $true -ExtraInfo 'Items moved to quarantine in this run are not affected.'
        }
    }
    Write-GLog $LogFile "Windows.old/Recycle Bin: $($items.Count) item(s)."
    return $items
}

function Get-DismAnalysis {
    param([string]$Output)
    $bytes = [int64]0; $packages = 0; $recommended = $false; $found = $false
    $patterns = @(
        '(?im)^\s*Backups and Disabled Features\s*:\s*([0-9\.,]+\s*[KMGT]?B)\s*$',
        '(?im)^\s*Cache and Temporary Data\s*:\s*([0-9\.,]+\s*[KMGT]?B)\s*$'
    )
    foreach ($pat in $patterns) {
        $m = [regex]::Match($Output, $pat)
        if ($m.Success) { $bytes += Convert-SizeTextToBytes $m.Groups[1].Value; $found = $true }
    }
    $m = [regex]::Match($Output, '(?im)^\s*Number of Reclaimable Packages\s*:\s*(\d+)')
    if ($m.Success) { $packages = [int]$m.Groups[1].Value; $found = $true }
    $m = [regex]::Match($Output, '(?im)^\s*Component Store Cleanup Recommended\s*:\s*(Yes|No)')
    if ($m.Success) { $recommended = ($m.Groups[1].Value -eq 'Yes'); $found = $true }
    return [pscustomobject]@{ Found = $found; Bytes = $bytes; Packages = $packages; Recommended = $recommended }
}

function Invoke-ScanWinSxS {
    param([hashtable]$State, [string]$LogFile)
    $items = @()
    Set-JobProgress -State $State -Status 'Running DISM /AnalyzeComponentStore (read-only)...'
    $dism = Join-Path $env:SystemRoot 'System32\Dism.exe'
    # Optional read-only analysis: short limit so the scan does not hang.
    $dismTimeout = 120
    $res = Invoke-ExternalProcess -FilePath $dism -Arguments '/English /Online /Cleanup-Image /AnalyzeComponentStore' -TimeoutSeconds $dismTimeout -State $State -StatusPrefix 'DISM AnalyzeComponentStore (read-only)'
    if ($res.ExitCode -ne 0 -and -not $res.TimedOut -and -not $res.Cancelled) {
        $res2 = Invoke-ExternalProcess -FilePath $dism -Arguments '/Online /Cleanup-Image /AnalyzeComponentStore' -TimeoutSeconds 60 -State $State -StatusPrefix 'DISM AnalyzeComponentStore (read-only)'
        if ($res2.Cancelled) { $res = $res2 } elseif ($res2.ExitCode -eq 0) { $res = $res2 }
    }
    if ($res.Cancelled) {
        # DISM is the last scan step: cancelling here only skips DISM and keeps all results already collected.
        $State.CancelRequested = $false
        Write-GLog $LogFile 'DISM AnalyzeComponentStore cancelled by the user; step skipped and scan completed with the remaining items.' 'WARN'
        return @(New-ScanItem -Category 'WinSxS (DISM)' -Name 'WinSxS - DISM analysis skipped' -Path (Join-Path $env:SystemRoot 'WinSxS') -Bytes 0 -CanDelete 'No' -Risk 'Low' `
            -What 'Analysis of the Windows component store via DISM (read-only).' -Consequence 'Nothing was done. WinSxS cleanup will not be offered in this run. For diagnostics, run manually in an elevated PowerShell: Dism /Online /Cleanup-Image /AnalyzeComponentStore' `
            -Recoverable 'Not applicable.' -Certainty 'Low' -Reason 'DISM analysis skipped because you clicked Cancel while it was running. Nothing was changed.' -Action 'None')
    }
    if ($res.TimedOut) {
        Write-GLog $LogFile ("DISM AnalyzeComponentStore reached the {0}s timeout (DismHost may have been terminated)." -f $dismTimeout) 'WARN'
        return @(New-ScanItem -Category 'WinSxS (DISM)' -Name 'WinSxS - DISM analysis timed out' -Path (Join-Path $env:SystemRoot 'WinSxS') -Bytes 0 -CanDelete 'No' -Risk 'Medium' `
            -What 'Analysis of the Windows component store via DISM (read-only).' -Consequence 'Nothing will be done. WinSxS cleanup will not be offered in this run. If you want diagnostics, run manually in an elevated PowerShell: Dism /Online /Cleanup-Image /AnalyzeComponentStore' `
            -Recoverable 'Not applicable.' -Certainty 'Low' -Reason ("Time limit of {0} seconds exceeded; DISM is often slow on machines with many pending updates or a slow disk. Nothing was changed." -f $dismTimeout) -Action 'None')
    }
    $combined = ($res.StdOut + "`n" + $res.StdErr)
    Write-GLog $LogFile ("DISM AnalyzeComponentStore exit={0} in {1}s; output: {2}" -f $res.ExitCode, $res.ElapsedSeconds, (($combined -replace '\s+', ' ').Trim()))
    if ($res.ExitCode -ne 0) {
        $errLine = (($combined -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | '
        return @(New-ScanItem -Category 'WinSxS (DISM)' -Name 'WinSxS - DISM analysis unavailable' -Path (Join-Path $env:SystemRoot 'WinSxS') -Bytes 0 -CanDelete 'No' -Risk 'Medium' `
            -What 'Analysis of the Windows component store via DISM.' -Consequence 'Nothing will be done. WinSxS cleanup is only allowed through the official tool (DISM) and the analysis was not completed.' `
            -Recoverable 'Not applicable.' -Certainty 'Low' -Reason ("DISM returned code {0}: {1}" -f $res.ExitCode, $errLine) -Action 'None')
    }
    $an = Get-DismAnalysis $res.StdOut
    if (-not $an.Found) {
        return @(New-ScanItem -Category 'WinSxS (DISM)' -Name 'WinSxS - could not parse the DISM analysis' -Path (Join-Path $env:SystemRoot 'WinSxS') -Bytes 0 -CanDelete 'No' -Risk 'Medium' `
            -What 'Analysis of the Windows component store via DISM.' -Consequence 'Nothing will be done for safety, because the DISM output could not be parsed.' `
            -Recoverable 'Not applicable.' -Certainty 'Low' -Reason 'DISM output in an unexpected format.' -Action 'None')
    }
    if (-not $an.Recommended -and $an.Packages -le 0 -and $an.Bytes -le 0) {
        return @(New-ScanItem -Category 'WinSxS (DISM)' -Name 'WinSxS - cleanup not recommended by DISM' -Path (Join-Path $env:SystemRoot 'WinSxS') -Bytes 0 -CanDelete 'No' -Risk 'Low' `
            -What 'Analysis of the Windows component store via DISM.' -Consequence 'Nothing to do right now. DISM did not identify relevant superseded packages for cleanup.' `
            -Recoverable 'Not applicable.' -Certainty 'High' -Reason 'DISM: Component Store Cleanup Recommended = No; 0 reclaimable packages.' -Action 'None')
    }
    $bytes = $an.Bytes
    return @(New-ScanItem -Category 'WinSxS (DISM)' -Name 'Official WinSxS component cleanup (DISM)' -Path (Join-Path $env:SystemRoot 'WinSxS') -Bytes $bytes `
        -CanDelete 'With care' -Risk 'High' -What 'Superseded components and update backups in WinSxS, accessed ONLY via Dism /StartComponentCleanup (without /ResetBase).' `
        -Consequence 'Removes superseded components and old backups. The cleanup CANNOT be undone; installed updates can still be uninstalled because /ResetBase is not used. It may take several minutes. If you need to roll back updates or analyze the component store, do not select it.' `
        -Recoverable 'No - permanent deletion done by DISM.' -Certainty 'High' -Reason ("DISM recommended cleanup: {0} reclaimable package(s); backups + cache total {1}. Estimate subject to variation." -f $an.Packages, (Format-Bytes $an.Bytes)) `
        -Action 'DismCleanup' -PreselectRequested $false -Irreversible $true -ExtraInfo 'Runs: Dism /Online /Cleanup-Image /StartComponentCleanup (without /ResetBase).')
}

function Invoke-ScanDevCaches {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $cfg = Get-ProtectionConfig
    $specs = @(
        @{ Cat = 'Developer caches'; Name = 'npm cache (_cacache)'; Path = (Join-Path $cfg.LocalAppData 'npm-cache\_cacache'); What = 'Cache of packages downloaded by npm.'; Cons = 'npm will need to download packages again on future installs; project node_modules are not touched.' },
        @{ Cat = 'Developer caches'; Name = 'npm cache (_cacache, roaming profile)'; Path = (Join-Path $cfg.RoamingAppData 'npm-cache\_cacache'); What = 'npm package cache in an alternative location (older versions).'; Cons = 'npm will need to download packages again on future installs.' },
        @{ Cat = 'Developer caches'; Name = 'pip cache'; Path = (Join-Path $cfg.LocalAppData 'pip\Cache'); What = 'Cache of wheels/packages downloaded by pip.'; Cons = 'pip will download packages again on future installs; existing virtual environments are not touched.' },
        @{ Cat = 'Developer caches'; Name = 'pip cache (.cache profile)'; Path = (Join-Path $cfg.UserProfile '.cache\pip'); What = 'pip package cache in an alternative location.'; Cons = 'pip will download packages again on future installs.' },
        @{ Cat = 'Developer caches'; Name = 'NuGet global packages'; Path = (Join-Path $cfg.UserProfile '.nuget\packages'); What = 'NuGet packages downloaded to the user global packages folder.'; Cons = 'NET projects will need to restore packages again (requires network or local source); projects and code are not touched.' },
        @{ Cat = 'Developer caches'; Name = 'NuGet HTTP cache (v3-cache)'; Path = (Join-Path $cfg.LocalAppData 'NuGet\v3-cache'); What = 'NuGet client HTTP response cache.'; Cons = 'NuGet will make new network requests; projects are not changed.' },
        @{ Cat = 'Developer caches'; Name = 'Gradle cache (caches)'; Path = (Join-Path $cfg.UserProfile '.gradle\caches'); What = 'Gradle dependency and artifact caches.'; Cons = 'Gradle builds will need to download dependencies again and will be slower on first run; projects are not touched.' },
        @{ Cat = 'Developer caches'; Name = 'Gradle Wrapper distributions'; Path = (Join-Path $cfg.UserProfile '.gradle\wrapper\dists'); What = 'Gradle distributions downloaded by the wrapper.'; Cons = 'Gradle Wrapper will download the distribution again when running builds.' },
        @{ Cat = 'Developer caches'; Name = 'Yarn cache (classic)'; Path = (Join-Path $cfg.LocalAppData 'Yarn\Cache'); What = 'Global package cache of classic Yarn.'; Cons = 'Yarn will need to download packages again; node_modules and the project .yarn/cache are not touched.' },
        @{ Cat = 'Developer caches'; Name = 'Go build cache'; Path = (Join-Path $cfg.LocalAppData 'go-build'); What = 'Go build cache (default GOCACHE).'; Cons = 'Future Go builds will be slower until the cache warms up again; code and modules are not touched.' },
        @{ Cat = 'Developer caches'; Name = 'Cargo registry cache (Rust)'; Path = (Join-Path $cfg.UserProfile '.cargo\registry\cache'); What = 'Crates downloaded by Cargo.'; Cons = 'Cargo will download crates again on future builds; code and Cargo.lock are not touched.' }
    )
    $seenPaths = @{}
    foreach ($spec in $specs) {
        Assert-NotCancelled $State
        $p = Get-NormalizedPath $spec.Path
        if ($seenPaths.ContainsKey($p.ToLowerInvariant())) { continue }
        $seenPaths[$p.ToLowerInvariant()] = $true
        $it = New-CacheFolderItem -Category $spec.Cat -Name $spec.Name -Targets @($p) -AllowedRoot $p -State $State -LogFile $LogFile `
            -What $spec.What -Consequence $spec.Cons -Recoverable 'No - cache rebuilt by the tool.' -Reason "Known cache folder: $p (contents only; the root folder remains)."
        if ($it) { $items += $it }
    }
    # Docker: build cache only, via official CLI (never touches images, containers or volumes).
    $docker = Get-Command docker.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($docker) {
        Assert-NotCancelled $State
        $df = Invoke-ExternalProcess -FilePath $docker.Source -Arguments 'system df --format "{{json .}}"' -TimeoutSeconds 20 -State $State -StatusPrefix 'docker system df'
        if ($df.Cancelled) { Assert-NotCancelled $State }
        if ($df.ExitCode -ne 0) {
            $reason = (($df.StdErr + ' ' + $df.StdOut) -replace '\s+', ' ').Trim()
            if ($reason.Length -gt 240) { $reason = $reason.Substring(0, 240) }
            $items += New-ScanItem -Category 'Developer caches' -Name 'Docker build cache - daemon unavailable' -Path 'docker builder prune' -Bytes 0 -CanDelete 'No' -Risk 'Low' `
                -What 'Docker Desktop build cache, cleanable only with "docker builder prune -f".' -Consequence 'Nothing will be done. Start Docker Desktop and scan again to measure and clean the build cache.' `
                -Recoverable 'Not applicable.' -Certainty 'Low' -Reason ("Docker CLI found, but 'docker system df' failed: {0}" -f $reason) -Action 'None'
        } else {
            $buildLine = $null; $reclaimBytes = [int64]0; $sizeBytes = [int64]0
            foreach ($line in ($df.StdOut -split "`r?`n")) {
                if (-not $line.Trim().StartsWith('{')) { continue }
                try { $o = $line | ConvertFrom-Json } catch { continue }
                $type = [string]$o.Type
                if ($type -match '(?i)build\s*cache') {
                    $buildLine = $o
                    $rec = [string]$o.Reclaimable
                    $rec = ($rec -replace '\s*\(.*?\)\s*', '').Trim()
                    $reclaimBytes = Convert-SizeTextToBytes $rec
                    $sizeBytes = Convert-SizeTextToBytes ([string]$o.Size)
                    break
                }
            }
            if (-not $buildLine) {
                Write-GLog $LogFile "Docker present, but the Build Cache row was not found in 'docker system df'." 'WARN'
            } elseif ($reclaimBytes -le 0) {
                $items += New-ScanItem -Category 'Developer caches' -Name 'Docker build cache - nothing reclaimable right now' -Path 'docker builder prune' -Bytes 0 -CanDelete 'No' -Risk 'Low' `
                    -What 'Docker Desktop build cache.' -Consequence 'Nothing to do: the build cache is active/in use or empty at the moment.' -Recoverable 'Not applicable.' `
                    -Certainty 'High' -Reason ("docker system df: Build Cache total {0}, reclaimable 0 at the moment." -f (Format-Bytes $sizeBytes)) -Action 'None'
            } else {
                $items += New-ScanItem -Category 'Developer caches' -Name 'Docker build cache (docker builder prune)' -Path 'docker builder prune -f' -Bytes $reclaimBytes -CanDelete 'Yes' -Risk 'Low' `
                    -What 'Docker build cache only, removed by the official CLI "docker builder prune -f". Images, containers, volumes, networks and active builds are not removed.' `
                    -Consequence 'Next Docker builds will be slower until the cache is rebuilt. Images, containers, volumes and networks are not affected.' `
                    -Recoverable 'No - cache rebuilt on future builds.' -Certainty 'High' -Reason ("docker system df: Build Cache reclaimable ~{0} of {1}." -f (Format-Bytes $reclaimBytes), (Format-Bytes $sizeBytes)) `
                    -Action 'DockerPrune' -PreselectRequested $true -Irreversible $false -ExtraInfo 'Runs: docker builder prune -f'
            }
        }
    }
    Write-GLog $LogFile "Developer caches: $($items.Count) item(s)."
    return $items
}

function Get-InstalledAppInventory {
    $regPaths = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $apps = @()
    foreach ($rp in $regPaths) {
        try {
            foreach ($p in (Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue)) {
                if ($p.DisplayName) {
                    $apps += [pscustomobject]@{ DisplayName = [string]$p.DisplayName; InstallLocation = [string]$p.InstallLocation; Publisher = [string]$p.Publisher }
                }
            }
        } catch { }
    }
    $tokens = New-Object 'System.Collections.Generic.HashSet[string]'
    $norms = New-Object 'System.Collections.Generic.HashSet[string]'
    $locs = @()
    foreach ($a in $apps) {
        $n = ConvertTo-NormalizedName $a.DisplayName
        if ($n) { [void]$norms.Add($n) }
        foreach ($t in @(Get-NameTokens $a.DisplayName)) { [void]$tokens.Add($t) }
        foreach ($t in @(Get-NameTokens $a.Publisher)) { [void]$tokens.Add($t) }
        if (-not [string]::IsNullOrWhiteSpace($a.InstallLocation)) {
            $loc = [Environment]::ExpandEnvironmentVariables($a.InstallLocation.Trim().Trim('"'))
            if ($loc -match '^[A-Za-z]:\\') { $locs += (Get-NormalizedPath $loc) }
        }
    }
    return [pscustomobject]@{ Apps = $apps; Tokens = $tokens; DisplayNorms = $norms; InstallLocations = [string[]]$locs }
}

function Test-FolderMatchesInstalled {
    param([string]$FolderPath, [string]$FolderName, [pscustomobject]$Inventory)
    foreach ($loc in $Inventory.InstallLocations) {
        if ((Test-IsPathInside -Path $loc -Root $FolderPath -AllowEqual) -or (Test-IsPathInside -Path $FolderPath -Root $loc -AllowEqual)) { return $true }
    }
    $norm = ConvertTo-NormalizedName $FolderName
    if ($norm.Length -lt 4) { return $true }
    $candidates = @($norm)
    $trim = $norm -replace '(corporation|corp|inc|ltd|llc|software|technologies|technology|studio|studios|\d+)$', ''
    if ($trim.Length -ge 4 -and $trim -ne $norm) { $candidates += $trim }
    foreach ($c in $candidates) {
        if ($Inventory.Tokens.Contains($c)) { return $true }
        foreach ($dn in $Inventory.DisplayNorms) {
            if ($dn.Contains($c)) { return $true }
            if ($c.Contains($dn) -and $dn.Length -ge 5) { return $true }
        }
    }
    return $false
}

function Get-SoftwareRegistryNames {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($p in @('HKCU:\Software', 'HKLM:\Software', 'HKLM:\Software\WOW6432Node')) {
        try {
            foreach ($k in (Get-ChildItem -Path $p -ErrorAction SilentlyContinue)) {
                $n = ConvertTo-NormalizedName $k.PSChildName
                if ($n.Length -ge 4) { [void]$set.Add($n) }
            }
        } catch { }
    }
    return $set
}

function Invoke-ScanLeftovers {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $cfg = Get-ProtectionConfig
    Set-JobProgress -State $State -Status 'Comparing folders with installed apps and the registry...'
    $inventory = Get-InstalledAppInventory
    $regNames = Get-SoftwareRegistryNames
    Write-GLog $LogFile ("Installed app inventory: {0} entries; {1} names in the registry." -f $inventory.Apps.Count, $regNames.Count)

    $knownLocal = @('microsoft','packages','temp','connecteddevicesplatform','comms','crashdumps','d3dscache','placeholdertilelogofolder','publish','virtualstore','tiledatalayer','fontcache','iconcache','history','peerdistrepub','programs','gimmemycspaceback','npm-cache','pip','nuget','yarn','go-build','pnpm','pnpm-store')
    $knownRoaming = @('microsoft','gimmemycspaceback','npm-cache','nuget')
    $knownPd = @('microsoft','package cache','packages','gimmemycspaceback','windows defender','application data','usoshared','regidlebackup','ntuser.pol','microsoft update health tools')
    $knownPf = @('windowsapps','common files','windows defender','windows nt','internet explorer','reference assemblies','dotnet','powershell','windows mail','windows media player','windows photo viewer','windows sidebar','windows portable devices','windows security','windows update','microsoft','msbuild','microsoft office','microsoft.net','iis','iis express','application verifier','html help workshop','msxml 6.0','uninstall information','modifiablewindowsapps','windows kits','windows powershell','gimmemycspaceback')

    $roots = @(
        @{ Path = $cfg.LocalAppData; Label = 'AppData\Local'; Known = $knownLocal },
        @{ Path = $cfg.RoamingAppData; Label = 'AppData\Roaming'; Known = $knownRoaming },
        @{ Path = $cfg.ProgramData; Label = 'ProgramData'; Known = $knownPd },
        @{ Path = (Get-NormalizedPath $env:ProgramFiles); Label = 'Program Files'; Known = $knownPf },
        @{ Path = (Get-NormalizedPath ([Environment]::GetFolderPath('ProgramFilesX86'))); Label = 'Program Files (x86)'; Known = $knownPf }
    )
    $found = @()
    $leftSw = [Diagnostics.Stopwatch]::StartNew()
    $budgetHit = $false; $budgetMs = 30000
    foreach ($root in $roots) {
        Assert-NotCancelled $State
        if ($budgetHit) { break }
        if (-not $root.Path -or -not [IO.Directory]::Exists($root.Path) -or (Test-IsReparsePoint $root.Path)) { continue }
        Set-JobProgress -State $State -Status ("Analyzing leftovers in $($root.Label)...")
        foreach ($dir in @(Get-SafeDirectories $root.Path)) {
            Assert-NotCancelled $State
            if ($leftSw.ElapsedMilliseconds -ge $budgetMs) { $budgetHit = $true; break }
            $leaf = Split-Path -Leaf $dir
            $leafLower = $leaf.ToLowerInvariant()
            if ($root.Known -contains $leafLower) { continue }
            if ($leafLower.StartsWith('windows')) { continue }
            if (Test-FolderMatchesInstalled -FolderPath $dir -FolderName $leaf -Inventory $inventory) { continue }
            Write-GLog $LogFile ("Leftovers: measuring candidate '{0}' ({1})..." -f $dir, $root.Label)
            $st = Get-SafeTreeStats -Path $dir -State $State -LogFile $LogFile -TimeLimitMs 2500
            if ($st.Partial) { Write-GLog $LogFile ("Leftovers: measurement of '{0}' limited to 2.5s (size may be underestimated)." -f $dir) 'WARN' }
            if ($st.Bytes -lt 1MB) { continue }
            $norm = ConvertTo-NormalizedName $leaf
            $trace = ($norm.Length -ge 4 -and $regNames.Contains($norm))
            $certainty = if ($trace) { 'Medium' } else { 'Low' }
            $risk = if ($trace) { 'Medium' } else { 'High' }
            $reason = if ($trace) {
                "Folder in $($root.Label) without a corresponding installed app in DisplayName/InstallLocation; a registry key with the same name exists ('$leaf'), indicating leftover configuration."
            } else {
                "Folder in $($root.Label) without a corresponding installed app in DisplayName/InstallLocation and without a matching registry key. May be a portable app, service or driver - low certainty."
            }
            if ($st.Partial) { $reason += ' Partial size: folder is very large, measurement limited to 2.5s.' }
            $found += [pscustomobject]@{ Dir = $dir; Root = $root.Path; Bytes = $st.Bytes; Leaf = $leaf; Label = $root.Label; Certainty = $certainty; Risk = $risk; Reason = $reason }
        }
    }
    if ($budgetHit) { Write-GLog $LogFile 'Leftovers: 30s budget reached; some folders were not evaluated in this run.' 'WARN' }
    $chosen = @($found | Sort-Object Bytes -Descending | Select-Object -First 40)
    if ($found.Count -gt $chosen.Count) { Write-GLog $LogFile ("Leftovers: {0} candidates found; showing the {1} largest." -f $found.Count, $chosen.Count) 'WARN' }
    foreach ($f in $chosen) {
        $certLabel = $f.Certainty
        $items += New-ScanItem -Category 'Uninstalled app leftovers' -Name ("Possible leftover: $($f.Leaf) ($($f.Label))") -Path $f.Dir -Targets @($f.Dir) -AllowedRoot $f.Root -Bytes $f.Bytes `
            -CanDelete 'With care' -Risk $f.Risk -What "Third-party folder that appears to be a leftover from an uninstalled application (certainty $certLabel)." `
            -Consequence 'The folder will be MOVED to quarantine (not deleted). If it belongs to a portable app, driver or service still in use, that software may stop working until you restore the folder.' `
            -Recoverable 'Yes - quarantine in C:\ProgramData\GimmeMyCSpaceBack\Quarantine.' -Certainty $f.Certainty -Reason $f.Reason -Action 'QuarantinePaths' -PreselectRequested $false
    }
    Write-GLog $LogFile "App leftovers: $($items.Count) item(s) (from $($found.Count) candidate(s))."
    return $items
}

function Get-PersonalFilesForAnalysis {
    param([int64]$MinBytes, [hashtable]$State, [string]$LogFile)
    $roots = @(); foreach ($n in @('Downloads','Documents','Desktop','Pictures','Videos','Music')) { $roots += (Get-KnownUserFolder $n) }
    $files = @(); $seen = @{}
    $sw = [Diagnostics.Stopwatch]::StartNew(); $budgetMs = 25000; $maxFiles = 3000; $truncated = $false; $scanned = 0
    foreach ($root in $roots) {
        if ($truncated) { break }
        if (-not $root -or -not [IO.Directory]::Exists($root) -or (Test-IsReparsePoint $root)) { continue }
        Set-JobProgress -State $State -Status ("Scanning personal folder (read-only): {0}..." -f $root)
        $stack = New-Object 'System.Collections.Generic.Stack[string]'; $stack.Push($root)
        while ($stack.Count -gt 0 -and -not $truncated) {
            Assert-NotCancelled $State
            if ($sw.ElapsedMilliseconds -ge $budgetMs -or $files.Count -ge $maxFiles) { $truncated = $true; break }
            $dir = $stack.Pop()
            try { $entries = [IO.Directory]::GetFileSystemEntries($dir) } catch { continue }
            foreach ($e in $entries) {
                $scanned++
                if (($scanned % 200) -eq 0) {
                    Assert-NotCancelled $State
                    if ($sw.ElapsedMilliseconds -ge $budgetMs -or $files.Count -ge $maxFiles) { $truncated = $true; break }
                }
                try {
                    $attr = [IO.File]::GetAttributes($e)
                    if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    if (($attr -band [IO.FileAttributes]::Directory) -ne 0) { $stack.Push($e); continue }
                    if (($attr -band [IO.FileAttributes]::Offline) -ne 0) { continue }
                    $fi = [IO.FileInfo]::new($e)
                    if ($fi.Length -lt $MinBytes) { continue }
                    $key = $fi.FullName.ToLowerInvariant()
                    if (-not $seen.ContainsKey($key)) {
                        $seen[$key] = $true
                        $files += [pscustomobject]@{ FullName = $fi.FullName; Length = [int64]$fi.Length; LastWriteTimeUtc = $fi.LastWriteTimeUtc; Root = $root }
                    }
                } catch { }
            }
        }
    }
    Write-GLog $LogFile ("Personal folders: {0} entries scanned in {1:N1}s; {2} file(s) >= {3} collected; partial={4}." -f $scanned, $sw.Elapsed.TotalSeconds, $files.Count, (Format-Bytes $MinBytes), $truncated) $(if ($truncated) { 'WARN' } else { 'INFO' })
    return $files
}

function Get-FileSha256 {
    param([string]$Path, [hashtable]$State)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $buf = New-Object byte[] 1048576
            $out = New-Object 'System.Collections.Generic.List[byte]'
            while (($read = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
                if ($State -and $State.CancelRequested) { throw [OperationCanceledException]::new('Cancelled by the user.') }
                $chunk = New-Object byte[] $read
                [Array]::Copy($buf, 0, $chunk, 0, $read)
                $out.AddRange($chunk)
            }
            return ([BitConverter]::ToString($sha.ComputeHash($out.ToArray())) -replace '-', '').ToLowerInvariant()
        } finally { $fs.Dispose(); $sha.Dispose() }
    } catch [OperationCanceledException] { throw } catch { return $null }
}

function Invoke-ScanLargeAndDuplicates {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $minDup = 50MB; $minLarge = 500MB
    Set-JobProgress -State $State -Status 'Looking for large and duplicate files in personal folders (read-only)...'
    $files = @(Get-PersonalFilesForAnalysis -MinBytes $minDup -State $State -LogFile $LogFile)
    Write-GLog $LogFile ("Personal files >= 50 MB analyzed: {0}" -f $files.Count)

    $maxHashFileBytes = 1GB
    $sizeGroups = @($files | Group-Object Length | Where-Object { $_.Count -gt 1 -and [int64]$_.Name -le $maxHashFileBytes } | Sort-Object { [int64]$_.Name } -Descending)
    $hashGroups = @{}
    $groupIndex = 0; $hashSw = [Diagnostics.Stopwatch]::StartNew(); $hashBudgetMs = 18000; $hashedBytes = [int64]0; $hashCapBytes = 2GB; $hashPartial = $false
    foreach ($g in $sizeGroups) {
        if ($hashPartial) { break }
        $groupIndex++
        if ($hashSw.ElapsedMilliseconds -ge $hashBudgetMs -or $hashedBytes -ge $hashCapBytes) { $hashPartial = $true; Write-GLog $LogFile 'Duplicates: hash budget (18s/2 GB) reached; remaining groups were not compared.' 'WARN'; break }
        foreach ($f in $g.Group) {
            Assert-NotCancelled $State
            if ($hashSw.ElapsedMilliseconds -ge $hashBudgetMs -or $hashedBytes -ge $hashCapBytes) { $hashPartial = $true; break }
            if (($groupIndex % 2) -eq 0) { Set-JobProgress -State $State -Status ("Computing duplicate hashes ({0}/{1} groups)..." -f $groupIndex, $sizeGroups.Count) }
            $h = Get-FileSha256 -Path $f.FullName -State $State
            $hashedBytes += [int64]$f.Length
            if (-not $h) { continue }
            $key = '{0}:{1}' -f $f.Length, $h
            if (-not $hashGroups.ContainsKey($key)) { $hashGroups[$key] = @() }
            $hashGroups[$key] += $f
        }
    }
    Write-GLog $LogFile ("Duplicates: {0} same-size group(s); hashed {1} in {2:N1}s; partial={3}." -f $sizeGroups.Count, (Format-Bytes $hashedBytes), $hashSw.Elapsed.TotalSeconds, $hashPartial) $(if ($hashPartial) { 'WARN' } else { 'INFO' })
    $dupMembers = New-Object 'System.Collections.Generic.HashSet[string]'
    $dupCopies = @()
    foreach ($key in $hashGroups.Keys) {
        $members = @($hashGroups[$key] | Sort-Object LastWriteTimeUtc, @{ Expression = { $_.FullName.Length } })
        if ($members.Count -lt 2) { continue }
        foreach ($m in $members) { [void]$dupMembers.Add($m.FullName.ToLowerInvariant()) }
        $keep = $members[0]
        for ($i = 1; $i -lt $members.Count; $i++) {
            $dupCopies += [pscustomobject]@{ Copy = $members[$i]; Keep = $keep }
        }
    }
    $dupChosen = @($dupCopies | Sort-Object { $_.Copy.Length } -Descending | Select-Object -First 50)
    if ($dupCopies.Count -gt $dupChosen.Count) { Write-GLog $LogFile ("Duplicates: {0} copies found; showing the {1} largest." -f $dupCopies.Count, $dupChosen.Count) 'WARN' }
    foreach ($d in $dupChosen) {
        $it = New-FileListItem -Category 'Duplicates' -Name ("Duplicate copy: $($d.Copy.FullName | Split-Path -Leaf)") -PathDisplay $d.Copy.FullName -Targets @($d.Copy.FullName) -AllowedRoot $d.Copy.Root `
            -What 'Identical copy of another file found in your personal folders (same size and SHA-256 hash).' `
            -Consequence ("The extra copy will be moved to quarantine. The copy kept at '{0}' remains intact. If this copy is used by an app or shortcut, it will no longer find it until you restore it." -f $d.Keep.FullName) `
            -Recoverable 'Yes - quarantine in C:\ProgramData\GimmeMyCSpaceBack\Quarantine.' -CanDelete 'With care' -Risk 'Medium' -Certainty 'High' `
            -Reason ("Same size ({0}) and identical SHA-256 to '{1}'." -f (Format-Bytes $d.Copy.Length), $d.Keep.FullName) -Action 'QuarantinePaths' -Preselect $false
        if ($it) { $items += $it }
    }
    $largeCandidates = @($files | Where-Object { $_.Length -ge $minLarge -and -not $dupMembers.Contains($_.FullName.ToLowerInvariant()) } | Sort-Object Length -Descending | Select-Object -First 50)
    foreach ($f in $largeCandidates) {
        $age = [int][Math]::Floor(((Get-Date).ToUniversalTime() - $f.LastWriteTimeUtc).TotalDays)
        $it = New-FileListItem -Category 'Large files' -Name ("Large file: $($f.FullName | Split-Path -Leaf)") -PathDisplay $f.FullName -Targets @($f.FullName) -AllowedRoot $f.Root `
            -What 'Large file (>= 500 MB) in a personal folder (Downloads, Documents, Desktop, Pictures, Videos or Music).' `
            -Consequence 'The file will be moved to quarantine; applications and shortcuts that depend on it will no longer find it until you restore it. It is not permanently deleted.' `
            -Recoverable 'Yes - quarantine in C:\ProgramData\GimmeMyCSpaceBack\Quarantine.' -CanDelete 'With care' -Risk 'Medium' -Certainty 'High' `
            -Reason ("Size {0} (>= 500 MB); last modified {1} day(s) ago." -f (Format-Bytes $f.Length), $age) -Action 'QuarantinePaths' -Preselect $false
        if ($it) { $items += $it }
    }
    Write-GLog $LogFile ("Large/duplicate files: {0} item(s); {1} duplicate copy(ies), {2} large file(s)." -f $items.Count, $dupChosen.Count, $largeCandidates.Count)
    return $items
}

function Invoke-ScanOldInstallers {
    param([hashtable]$State, [string]$LogFile)
    $items = @(); $dl = Get-KnownUserFolder 'Downloads'
    if (-not $dl -or -not [IO.Directory]::Exists($dl) -or (Test-IsReparsePoint $dl)) { return $items }
    $exts = @('.msi','.msp','.exe','.msix','.msixbundle','.appx','.appxbundle','.iso','.img','.mst')
    $cutoff = (Get-Date).AddDays(-30)
    $cands = @()
    $sw = [Diagnostics.Stopwatch]::StartNew(); $budgetMs = 8000; $scanned = 0; $truncated = $false
    $stack = New-Object 'System.Collections.Generic.Stack[string]'; $stack.Push($dl)
    while ($stack.Count -gt 0 -and -not $truncated) {
        Assert-NotCancelled $State
        if ($sw.ElapsedMilliseconds -ge $budgetMs -or $scanned -ge 25000) { $truncated = $true; break }
        $dir = $stack.Pop()
        try { $entries = [IO.Directory]::GetFileSystemEntries($dir) } catch { continue }
        foreach ($e in $entries) {
            $scanned++
            if (($scanned % 200) -eq 0) {
                Assert-NotCancelled $State
                if ($sw.ElapsedMilliseconds -ge $budgetMs -or $scanned -ge 25000) { $truncated = $true; break }
            }
            try {
                $attr = [IO.File]::GetAttributes($e)
                if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                if (($attr -band [IO.FileAttributes]::Directory) -ne 0) { $stack.Push($e); continue }
                if (($attr -band [IO.FileAttributes]::Offline) -ne 0) { continue }
                $fi = [IO.FileInfo]::new($e)
                if ($exts -notcontains $fi.Extension.ToLowerInvariant()) { continue }
                if ($fi.LastWriteTime -gt $cutoff) { continue }
                $cands += [pscustomobject]@{ File = $fi; Days = [int][Math]::Floor(((Get-Date) - $fi.LastWriteTime).TotalDays) }
            } catch { }
        }
    }
    if ($truncated) { Write-GLog $LogFile ("Old installers: partial scan of Downloads limited to 8s/25,000 entries ({0} entries); run again if needed." -f $scanned) 'WARN' }
    $chosen = @($cands | Sort-Object { $_.File.Length } -Descending | Select-Object -First 100)
    foreach ($c in $chosen) {
        $it = New-FileListItem -Category 'Old installers' -Name ("Old installer: $($c.File.Name)") -PathDisplay $c.File.FullName -Targets @($c.File.FullName) -AllowedRoot $dl `
            -What 'Old installer or installation image (older than 30 days) in the Downloads folder.' `
            -Consequence 'The installer will be moved to quarantine; if you still need it to reinstall something, restore it. The installed program is not affected.' `
            -Recoverable 'Yes - quarantine in C:\ProgramData\GimmeMyCSpaceBack\Quarantine.' -CanDelete 'With care' -Risk 'Medium' -Certainty 'High' `
            -Reason ("Extension {0}; last modified {1} day(s) ago (> 30 days)." -f $c.File.Extension.ToLowerInvariant(), $c.Days) -Action 'QuarantinePaths' -Preselect $false
        if ($it) { $items += $it }
    }
    if ($cands.Count -gt $chosen.Count) { Write-GLog $LogFile ("Old installers: {0} found; showing the {1} largest." -f $cands.Count, $chosen.Count) 'WARN' }
    Write-GLog $LogFile "Old installers: $($items.Count) item(s)."
    return $items
}

function Invoke-ScanHibernation {
    param([hashtable]$State, [string]$LogFile)
    $items = @()
    $hib = Join-Path $env:SystemDrive 'hiberfil.sys'
    if ([IO.File]::Exists($hib) -and -not (Test-IsReparsePoint $hib)) {
        try {
            $len = ([IO.FileInfo]::new($hib)).Length
            if ($len -gt 0) {
                $items += New-ScanItem -Category 'Hibernation' -Name 'Hibernation file (hiberfil.sys)' -Path $hib -Targets @() -AllowedRoot '' -Bytes $len `
                    -CanDelete 'With care' -Risk 'Medium' -What 'File used to hibernate the PC and by Windows Fast Startup.' `
                    -Consequence 'Runs "powercfg /h off": disables hibernation and Fast Startup; Windows removes hiberfil.sys. You can re-enable it later with "powercfg /h on".' `
                    -Recoverable 'Yes - re-enable with "powercfg /h on"; the file is recreated by Windows.' -Certainty 'High' -Reason 'C:\hiberfil.sys present and larger than zero.' `
                    -Action 'DisableHibernate' -PreselectRequested $false -Irreversible $false -ExtraInfo 'Runs: powercfg.exe /h off'
            }
        } catch { Write-GLog $LogFile "Could not read hiberfil.sys: $($_.Exception.Message)" 'WARN' }
    }
    Write-GLog $LogFile "Hibernation: $($items.Count) item(s)."
    return $items
}

function Invoke-ScanJob {
    param([hashtable]$State, [hashtable]$Payload)
    $log = [string]$Payload.LogFile
    $steps = @(
        @{ Label = 'Temporary files & thumbnails'; Fn = 'Invoke-ScanTemps'; W = 8 },
        @{ Label = 'Logs & dumps'; Fn = 'Invoke-ScanLogsAndDumps'; W = 5 },
        @{ Label = 'Browser caches'; Fn = 'Invoke-ScanBrowserCaches'; W = 10 },
        @{ Label = 'App & launcher caches'; Fn = 'Invoke-ScanAppAndLauncherCaches'; W = 7 },
        @{ Label = 'GPU driver caches'; Fn = 'Invoke-ScanGpuCaches'; W = 5 },
        @{ Label = 'Windows Update & Delivery Optimization'; Fn = 'Invoke-ScanWindowsUpdate'; W = 8 },
        @{ Label = 'Windows.old & Recycle Bin'; Fn = 'Invoke-ScanWindowsOldAndRecycleBin'; W = 5 },
        @{ Label = 'Developer caches & Docker'; Fn = 'Invoke-ScanDevCaches'; W = 8 },
        @{ Label = 'Uninstalled app leftovers'; Fn = 'Invoke-ScanLeftovers'; W = 15 },
        @{ Label = 'Large files & duplicates'; Fn = 'Invoke-ScanLargeAndDuplicates'; W = 10 },
        @{ Label = 'Old installers in Downloads'; Fn = 'Invoke-ScanOldInstallers'; W = 3 },
        @{ Label = 'Hibernation file'; Fn = 'Invoke-ScanHibernation'; W = 2 },
        # DISM last: if it is slow or times out, all other results have already been collected.
        @{ Label = 'WinSxS via DISM (read-only)'; Fn = 'Invoke-ScanWinSxS'; W = 9 }
    )
    $total = 0; foreach ($s in $steps) { $total += $s.W }
    $acc = 0; $all = @()
    Write-GLog $log ("SCAN STARTED (read-only). Version {0}; PowerShell {1}; user {2}; computer {3}." -f $script:GimmeVersion, $PSVersionTable.PSVersion, $env:USERNAME, $env:COMPUTERNAME)
    foreach ($s in $steps) {
        Assert-NotCancelled $State
        Set-JobProgress -State $State -Percent ([double]($acc * 100 / $total)) -Status ("Scanning: {0}..." -f $s.Label)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $res = & $s.Fn -State $State -LogFile $log
            if ($res) { $all += @($res) }
            Write-GLog $log ("Step '{0}' completed in {1:N1}s." -f $s.Label, $sw.Elapsed.TotalSeconds)
        } catch [OperationCanceledException] {
            throw
        } catch {
            Write-GLog $log ("ERROR in step '{0}': {1}" -f $s.Label, $_.Exception.Message) 'ERROR'
        }
        $acc += $s.W
        Set-JobProgress -State $State -Percent ([double]($acc * 100 / $total)) -Status ("Completed: {0}" -f $s.Label)
    }
    $State.ResultItems = @($all | Sort-Object @{ Expression = 'RiskOrder'; Descending = $false }, @{ Expression = 'SizeBytes'; Descending = $true })
    $preselectBytes = [int64]0; $totalBytes = [int64]0
    foreach ($it in $State.ResultItems) { $totalBytes += $it.Bytes; if ($it.Selected) { $preselectBytes += $it.Bytes } }
    Write-GLog $log ("SCAN COMPLETED: {0} item(s); {1} low-risk pre-selected ({2}); mapped total {3}." -f @($State.ResultItems).Count, @($State.ResultItems | Where-Object { $_.Selected }).Count, (Format-Bytes $preselectBytes), (Format-Bytes $totalBytes)) 'OK'
}

# ----------------------------- Safe cleanup -----------------------------

function Remove-FileSafely {
    param([string]$Path, [hashtable]$Stats, [hashtable]$State, [string]$LogFile, [bool]$DryRun = $false)
    if ($State -and $State.CancelRequested) { throw [OperationCanceledException]::new('Cancelled by the user.') }
    try {
        if (-not [IO.File]::Exists($Path)) { return }
        if (Test-IsReparsePoint $Path) { $Stats.Skipped++; Write-GLog $LogFile "SKIPPED (reparse point): $Path" 'WARN'; return }
        $len = [int64]0
        try { $len = ([IO.FileInfo]::new($Path)).Length } catch { }
        if ($DryRun) { $Stats.FreedBytes += $len; $Stats.RemovedFiles++; return }
        $attr = [IO.File]::GetAttributes($Path)
        if (($attr -band [IO.FileAttributes]::ReadOnly) -ne 0) { [IO.File]::SetAttributes($Path, ($attr -bxor [IO.FileAttributes]::ReadOnly)) }
        [IO.File]::Delete($Path)
        $Stats.FreedBytes += $len; $Stats.RemovedFiles++
    } catch {
        $Stats.Skipped++
        Write-GLog $LogFile ("SKIPPED (in use/no permission): {0} - {1}" -f $Path, $_.Exception.Message) 'WARN'
    }
}

function Remove-DirectoryTreeSafely {
    param([string]$Path, [hashtable]$Stats, [hashtable]$State, [string]$LogFile, [bool]$DryRun = $false)
    if ($State -and $State.CancelRequested) { throw [OperationCanceledException]::new('Cancelled by the user.') }
    try {
        if (-not [IO.Directory]::Exists($Path)) { return }
        $attr = [IO.File]::GetAttributes($Path)
        if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $Stats.Skipped++; Write-GLog $LogFile "SKIPPED (reparse point, link not followed): $Path" 'WARN'; return }
        $entries = @()
        try { $entries = [IO.Directory]::GetFileSystemEntries($Path) } catch { $Stats.Skipped++; Write-GLog $LogFile ("SKIPPED (no access): {0} - {1}" -f $Path, $_.Exception.Message) 'WARN'; return }
        foreach ($e in $entries) {
            if ($State -and $State.CancelRequested) { throw [OperationCanceledException]::new('Cancelled by the user.') }
            try {
                $a = [IO.File]::GetAttributes($e)
                if (($a -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $Stats.Skipped++; Write-GLog $LogFile "SKIPPED (reparse point, link not followed): $e" 'WARN'; continue }
                if (($a -band [IO.FileAttributes]::Directory) -ne 0) { Remove-DirectoryTreeSafely -Path $e -Stats $Stats -State $State -LogFile $LogFile -DryRun $DryRun }
                else { Remove-FileSafely -Path $e -Stats $Stats -State $State -LogFile $LogFile -DryRun $DryRun }
            } catch [OperationCanceledException] { throw } catch {
                $Stats.Skipped++; Write-GLog $LogFile ("SKIPPED: {0} - {1}" -f $e, $_.Exception.Message) 'WARN'
            }
        }
        if ($DryRun) { $Stats.RemovedDirs++; return }
        try {
            if ([IO.Directory]::GetFileSystemEntries($Path).Length -eq 0) { [IO.Directory]::Delete($Path, $false); $Stats.RemovedDirs++ }
            else { $Stats.Skipped++; Write-GLog $LogFile "Folder kept because it still contains files in use: $Path" 'WARN' }
        } catch { $Stats.Skipped++; Write-GLog $LogFile ("Folder kept: {0} - {1}" -f $Path, $_.Exception.Message) 'WARN' }
    } catch [OperationCanceledException] { throw } catch {
        $Stats.Skipped++; Write-GLog $LogFile ("SKIPPED (directory): {0} - {1}" -f $Path, $_.Exception.Message) 'WARN'
    }
}

function New-CleanupStats {
    return @{ FreedBytes = [int64]0; DeferredBytes = [int64]0; RemovedFiles = 0; RemovedDirs = 0; Skipped = 0; Moved = 0; Messages = @() }
}

function New-CleanupResult {
    param($Item, [hashtable]$Stats, [bool]$Success = $true, [bool]$Skipped = $false, [string]$Message = '', [string]$QuarantinePath = '', [bool]$External = $false, [bool]$Cancelled = $false, [bool]$DryRun = $false)
    return [pscustomobject]@{
        Id = $Item.Id; Name = $Item.Name; Category = $Item.Category; Action = $Item.Action; Success = $Success; Skipped = $Skipped; DryRun = $DryRun
        FreedBytes = [int64]$Stats.FreedBytes; DeferredBytes = [int64]$Stats.DeferredBytes; RemovedFiles = $Stats.RemovedFiles; RemovedDirs = $Stats.RemovedDirs
        SkippedCount = $Stats.Skipped; Moved = $Stats.Moved; Message = $Message; QuarantinePath = $QuarantinePath; External = $External; Cancelled = $Cancelled
    }
}

function Move-ToQuarantine {
    param([string]$SourcePath, $Item, [hashtable]$Context, [hashtable]$Stats)
    $state = $Context.State; $log = [string]$Context.LogFile; $dry = [bool]$Context.DryRun
    $cfg = $Context.Config
    $check = Test-PathSafeForRemoval -Path $SourcePath -AllowedRoot ([string]$Item.AllowedRoot) -Config $cfg
    if (-not $check.Ok) {
        $Stats.Skipped++; Write-GLog $log ("QUARANTINE BLOCKED: {0} - {1}" -f $SourcePath, $check.Reason) 'WARN'
        return $false
    }
    $existed = [IO.File]::Exists($SourcePath) -or [IO.Directory]::Exists($SourcePath)
    if (-not $existed) { $Stats.Skipped++; Write-GLog $log "QUARANTINE: source no longer exists: $SourcePath" 'WARN'; return $false }
    $bytes = [int64]0
    if ([IO.Directory]::Exists($SourcePath)) { $st = Get-SafeTreeStats -Path $SourcePath -State $state -LogFile $log; $bytes = $st.Bytes }
    else { try { $bytes = ([IO.FileInfo]::new($SourcePath)).Length } catch { } }
    $Context.Index++
    $leaf = Split-Path -Leaf $SourcePath
    $dest = Join-Path $Context.QuarantineDir ("{0:D3}_{1}" -f $Context.Index, $leaf)
    if ($dry) {
        $Stats.DeferredBytes += $bytes; $Stats.Moved++
        Write-GLog $log ("DRY-RUN: would move to quarantine: {0} -> {1} ({2})" -f $SourcePath, $dest, (Format-Bytes $bytes)) 'DRYRUN'
        return $true
    }
    try {
        if (-not [IO.Directory]::Exists($Context.QuarantineDir)) { [void][IO.Directory]::CreateDirectory($Context.QuarantineDir) }
        if ([IO.Directory]::Exists($SourcePath)) { [IO.Directory]::Move($SourcePath, $dest) }
        elseif ([IO.File]::Exists($SourcePath)) { [IO.File]::Move($SourcePath, $dest) }
        else { return $false }
        $Stats.DeferredBytes += $bytes; $Stats.Moved++
        $Context.Manifest += [pscustomobject]@{ OriginalPath = $SourcePath; QuarantinePath = $dest; Bytes = $bytes; Category = $Item.Category; Name = $Item.Name; MovedAt = (Get-Date).ToString('o') }
        Write-GLog $log ("QUARANTINE: {0} -> {1} ({2})" -f $SourcePath, $dest, (Format-Bytes $bytes)) 'ACTION'
        return $true
    } catch {
        $Stats.Skipped++
        Write-GLog $log ("QUARANTINE SKIPPED (in use/no permission): {0} - {1}" -f $SourcePath, $_.Exception.Message) 'WARN'
        return $false
    }
}

function Invoke-CleanupItem {
    param($Item, [hashtable]$Context, [hashtable]$State)
    $log = [string]$Context.LogFile; $dry = [bool]$Context.DryRun; $cfg = $Context.Config
    $stats = New-CleanupStats
    $action = [string]$Item.Action
    Write-GLog $log ("ITEM: [{0}] {1} | action={2} | risk={3} | can delete={4} | size={5} | path={6}" -f $Item.Category, $Item.Name, $action, $Item.Risk, $Item.CanDelete, (Format-Bytes $Item.Bytes), $Item.Path)

    if ($action -eq 'DeleteFolderContents' -or $action -eq 'DeletePath' -or $action -eq 'DeleteFiles') {
        $targets = @($Item.Targets)
        if ($targets.Count -eq 0) { return New-CleanupResult -Item $Item -Stats $stats -Success $false -Skipped $true -Message 'No valid targets.' -DryRun $dry }
        foreach ($t in $targets) {
            Assert-NotCancelled $State
            $allowEq = ($action -eq 'DeletePath')
            $allowContents = ($action -eq 'DeleteFolderContents')
            $chk = Test-PathSafeForRemoval -Path $t -AllowedRoot ([string]$Item.AllowedRoot) -Config $cfg -AllowContentsRoot:$allowContents -AllowEqualRoot:$allowEq
            if (-not $chk.Ok) {
                $stats.Skipped++; Write-GLog $log ("BLOCKED by the protection list: {0} - {1}" -f $t, $chk.Reason) 'WARN'
                continue
            }
            if ($action -eq 'DeleteFolderContents') {
                if (-not [IO.Directory]::Exists($t)) { continue }
                try { $entries = @([IO.Directory]::GetFileSystemEntries($t)) } catch { $stats.Skipped++; Write-GLog $log ("SKIPPED (no access): {0} - {1}" -f $t, $_.Exception.Message) 'WARN'; continue }
                foreach ($e in $entries) {
                    Assert-NotCancelled $State
                    try {
                        $a = [IO.File]::GetAttributes($e)
                        if (($a -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $stats.Skipped++; Write-GLog $log "SKIPPED (reparse point, link not followed): $e" 'WARN'; continue }
                        if (($a -band [IO.FileAttributes]::Directory) -ne 0) { Remove-DirectoryTreeSafely -Path $e -Stats $stats -State $State -LogFile $log -DryRun $dry }
                        else { Remove-FileSafely -Path $e -Stats $stats -State $State -LogFile $log -DryRun $dry }
                    } catch [OperationCanceledException] { throw } catch { $stats.Skipped++; Write-GLog $log ("SKIPPED: {0} - {1}" -f $e, $_.Exception.Message) 'WARN' }
                }
            } elseif ($action -eq 'DeletePath') {
                if ([IO.Directory]::Exists($t)) { Remove-DirectoryTreeSafely -Path $t -Stats $stats -State $State -LogFile $log -DryRun $dry }
                elseif ([IO.File]::Exists($t)) { Remove-FileSafely -Path $t -Stats $stats -State $State -LogFile $log -DryRun $dry }
            } else {
                if ([IO.File]::Exists($t)) { Remove-FileSafely -Path $t -Stats $stats -State $State -LogFile $log -DryRun $dry }
            }
        }
        $ok = (($stats.RemovedFiles + $stats.RemovedDirs) -gt 0) -or ($dry -and $stats.FreedBytes -gt 0)
        $msg = if ($dry) { "Simulation: {0} file(s) and {1} folder(s) would be removed; {2} skipped." -f $stats.RemovedFiles, $stats.RemovedDirs, $stats.Skipped }
               else { "Removed {0} file(s) and {1} folder(s); {2} skipped due to use/permission/protection." -f $stats.RemovedFiles, $stats.RemovedDirs, $stats.Skipped }
        Write-GLog $log ("RESULT: {0} | freed={1} | skipped={2}" -f $msg, (Format-Bytes $stats.FreedBytes), $stats.Skipped) $(if ($dry) { 'DRYRUN' } else { 'OK' })
        return New-CleanupResult -Item $Item -Stats $stats -Success $ok -Skipped (-not $ok) -Message $msg -DryRun $dry
    }

    if ($action -eq 'QuarantinePaths') {
        foreach ($t in @($Item.Targets)) {
            Assert-NotCancelled $State
            [void](Move-ToQuarantine -SourcePath $t -Item $Item -Context $Context -Stats $stats)
        }
        $ok = ($stats.Moved -gt 0)
        $msg = if ($dry) { "Simulation: {0} item(s) would be moved to quarantine ({1}); {2} skipped." -f $stats.Moved, (Format-Bytes $stats.DeferredBytes), $stats.Skipped }
               else { "Moved to quarantine: {0} ({1}); {2} skipped. Nothing was permanently deleted." -f $stats.Moved, (Format-Bytes $stats.DeferredBytes), $stats.Skipped }
        Write-GLog $log ("RESULT: {0} | quarantine={1} | skipped={2}" -f $msg, (Format-Bytes $stats.DeferredBytes), $stats.Skipped) $(if ($dry) { 'DRYRUN' } else { 'OK' })
        return New-CleanupResult -Item $Item -Stats $stats -Success $ok -Skipped (-not $ok) -Message $msg -QuarantinePath $Context.QuarantineDir -DryRun $dry
    }

    if ($action -eq 'DismCleanup') {
        if ($dry) { $stats.FreedBytes = [int64]$Item.Bytes; $stats.Messages += 'dry'; Write-GLog $log 'DRY-RUN: would run Dism /Online /Cleanup-Image /StartComponentCleanup (without /ResetBase).' 'DRYRUN'; return New-CleanupResult -Item $Item -Stats $stats -Success $true -Message 'Simulation: DISM /StartComponentCleanup would run (estimate subject to variation).' -DryRun $true }
        $before = Get-FreeSpaceC
        Set-JobProgress -State $State -Status 'Running DISM /StartComponentCleanup (may take a while)...'
        $dism = Join-Path $env:SystemRoot 'System32\Dism.exe'
        $r = Invoke-ExternalProcess -FilePath $dism -Arguments '/English /Online /Cleanup-Image /StartComponentCleanup' -TimeoutSeconds 1800 -State $State -StatusPrefix 'DISM StartComponentCleanup (may take a while)'
        if ($r.Cancelled) { $stats.Skipped++; return New-CleanupResult -Item $Item -Stats $stats -Success $false -Skipped $true -Message 'DISM cancelled; the process was terminated.' -Cancelled $true }
        if ($r.TimedOut) { $stats.Skipped++; Write-GLog $log 'DISM cleanup timed out.' 'ERROR'; return New-CleanupResult -Item $Item -Stats $stats -Success $false -Skipped $true -Message 'DISM exceeded the time limit (30 min).' }
        $out = ($r.StdOut + "`n" + $r.StdErr)
        Write-GLog $log ("DISM StartComponentCleanup exit={0} in {1}s; output: {2}" -f $r.ExitCode, $r.ElapsedSeconds, (($out -replace '\s+', ' ').Trim()))
        $after = Get-FreeSpaceC
        $delta = [int64][Math]::Max(0, $after - $before)
        $ok = ($r.ExitCode -eq 0 -or $r.ExitCode -eq 3010)
        if ($ok) { $stats.FreedBytes = $delta }
        $msg = if ($ok) { if ($r.ExitCode -eq 3010) { "DISM finished; reboot recommended (code 3010). Free space changed by {0}." -f (Format-Bytes $delta) } else { "DISM finished. Free space changed by {0} (measured before/after)." -f (Format-Bytes $delta) } }
               else { "DISM failed (code {0}). Check the log." -f $r.ExitCode }
        Write-GLog $log ("DISM RESULT: {0}" -f $msg) $(if ($ok) { 'OK' } else { 'ERROR' })
        return New-CleanupResult -Item $Item -Stats $stats -Success $ok -Skipped (-not $ok) -Message $msg -DryRun $false
    }

    if ($action -eq 'DisableHibernate') {
        if ($dry) { $stats.FreedBytes = [int64]$Item.Bytes; Write-GLog $log 'DRY-RUN: would run powercfg.exe /h off (would disable hibernation and Fast Startup).' 'DRYRUN'; return New-CleanupResult -Item $Item -Stats $stats -Success $true -Message 'Simulation: powercfg /h off would be executed.' -DryRun $true }
        $before = Get-FreeSpaceC
        Set-JobProgress -State $State -Status 'Disabling hibernation (powercfg /h off)...'
        $r = Invoke-ExternalProcess -FilePath (Join-Path $env:SystemRoot 'System32\powercfg.exe') -Arguments '/h off' -TimeoutSeconds 60 -State $State -StatusPrefix 'powercfg /h off'
        if ($r.Cancelled) { return New-CleanupResult -Item $Item -Stats $stats -Success $false -Skipped $true -Message 'Action cancelled.' -Cancelled $true }
        $after = Get-FreeSpaceC
        $delta = [int64][Math]::Max(0, $after - $before)
        $ok = ($r.ExitCode -eq 0)
        if ($ok) { $stats.FreedBytes = $delta }
        $msg = if ($ok) { "Hibernation and Fast Startup disabled; hiberfil.sys removed by Windows. Free space changed by {0}." -f (Format-Bytes $delta) } else { "powercfg /h off failed (code {0}): {1}" -f $r.ExitCode, (($r.StdErr + ' ' + $r.StdOut) -replace '\s+', ' ').Trim() }
        Write-GLog $log ("powercfg RESULT: {0}" -f $msg) $(if ($ok) { 'OK' } else { 'ERROR' })
        return New-CleanupResult -Item $Item -Stats $stats -Success $ok -Skipped (-not $ok) -Message $msg -DryRun $false
    }

    if ($action -eq 'EmptyRecycleBin') {
        if ($dry) { $stats.FreedBytes = [int64]$Item.Bytes; Write-GLog $log 'DRY-RUN: would run Clear-RecycleBin -DriveLetter C -Force.' 'DRYRUN'; return New-CleanupResult -Item $Item -Stats $stats -Success $true -Message 'Simulation: the C: Recycle Bin would be emptied permanently.' -DryRun $true }
        $before = Get-FreeSpaceC
        Set-JobProgress -State $State -Status 'Emptying the C: Recycle Bin...'
        $ok = $false; $err = ''
        try {
            Clear-RecycleBin -DriveLetter C -Force -Confirm:$false -ErrorAction Stop
            $ok = $true
        } catch {
            $err = $_.Exception.Message
            if ($err -match '(?i)empty|no items|0x8000FFFF') { $ok = $true } else { Write-GLog $log ("Clear-RecycleBin failed: {0}" -f $err) 'ERROR' }
        }
        $after = Get-FreeSpaceC
        $delta = [int64][Math]::Max(0, $after - $before)
        if ($ok) { $stats.FreedBytes = $delta }
        $msg = if ($ok) { "C: Recycle Bin emptied. Free space changed by {0} (measured before/after)." -f (Format-Bytes $delta) } else { "Could not empty the Recycle Bin: $err" }
        Write-GLog $log ("Recycle Bin RESULT: {0}" -f $msg) $(if ($ok) { 'OK' } else { 'ERROR' })
        return New-CleanupResult -Item $Item -Stats $stats -Success $ok -Skipped (-not $ok) -Message $msg -DryRun $false
    }

    if ($action -eq 'OpenDiskCleanup') {
        if ($dry) { Write-GLog $log 'DRY-RUN: would open the official Disk Cleanup (cleanmgr /d C:) for Windows.old; nothing would be deleted by the utility.' 'DRYRUN'; return New-CleanupResult -Item $Item -Stats $stats -Success $true -Message 'Simulation: the official Disk Cleanup would be opened for Windows.old.' -External $true -DryRun $true }
        try {
            Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\cleanmgr.exe') -ArgumentList '/d', 'C:' | Out-Null
            Write-GLog $log 'Official Disk Cleanup (cleanmgr /d C:) opened for Windows.old. Finish in the official window.' 'ACTION'
            return New-CleanupResult -Item $Item -Stats $stats -Success $true -Message 'Official Disk Cleanup opened. Select "Previous Windows installations" and confirm in the Windows window; the utility did not delete anything.' -External $true -DryRun $false
        } catch {
            $stats.Skipped++; Write-GLog $log ("Failed to open cleanmgr: {0}" -f $_.Exception.Message) 'ERROR'
            return New-CleanupResult -Item $Item -Stats $stats -Success $false -Skipped $true -Message ("Could not open Disk Cleanup: {0}" -f $_.Exception.Message) -DryRun $false
        }
    }

    if ($action -eq 'DockerPrune') {
        if ($dry) { $stats.FreedBytes = [int64]$Item.Bytes; Write-GLog $log 'DRY-RUN: would run docker builder prune -f.' 'DRYRUN'; return New-CleanupResult -Item $Item -Stats $stats -Success $true -Message 'Simulation: docker builder prune -f would be executed.' -DryRun $true }
        $docker = Get-Command docker.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $docker) { $stats.Skipped++; return New-CleanupResult -Item $Item -Stats $stats -Success $false -Skipped $true -Message 'Docker CLI not found.' -DryRun $false }
        $before = Get-FreeSpaceC
        Set-JobProgress -State $State -Status 'Running docker builder prune -f...'
        $r = Invoke-ExternalProcess -FilePath $docker.Source -Arguments 'builder prune -f' -TimeoutSeconds 600 -State $State -StatusPrefix 'docker builder prune'
        if ($r.Cancelled) { return New-CleanupResult -Item $Item -Stats $stats -Success $false -Skipped $true -Message 'Docker prune cancelled.' -Cancelled $true }
        $out = ($r.StdOut + "`n" + $r.StdErr)
        Write-GLog $log ("Docker builder prune exit={0}; output: {1}" -f $r.ExitCode, (($out -replace '\s+', ' ').Trim()))
        $m = [regex]::Match($out, '(?i)(?:Total reclaimed space)\s*:\s*([0-9\.,]+\s*[kMGTP]?B)')
        $parsed = if ($m.Success) { Convert-SizeTextToBytes $m.Groups[1].Value } else { [int64]0 }
        $after = Get-FreeSpaceC
        $delta = [int64][Math]::Max(0, $after - $before)
        $ok = ($r.ExitCode -eq 0)
        if ($ok) { $stats.FreedBytes = if ($parsed -gt 0) { $parsed } else { $delta } }
        $msg = if ($ok) { "docker builder prune finished; reclaimed space reported: {0}." -f (Format-Bytes $stats.FreedBytes) } else { "docker builder prune failed (code {0})." -f $r.ExitCode }
        Write-GLog $log ("Docker RESULT: {0}" -f $msg) $(if ($ok) { 'OK' } else { 'ERROR' })
        return New-CleanupResult -Item $Item -Stats $stats -Success $ok -Skipped (-not $ok) -Message $msg -DryRun $false
    }

    $stats.Skipped++
    Write-GLog $log ("UNKNOWN/BLOCKED ACTION: {0}" -f $action) 'ERROR'
    return New-CleanupResult -Item $Item -Stats $stats -Success $false -Skipped $true -Message ("Unsupported action: {0}" -f $action) -DryRun $dry
}

function Invoke-RestorePoint {
    param([string]$LogFile)
    try {
        Write-GLog $LogFile 'Creating a system restore point (Checkpoint-Computer)...' 'ACTION'
        Checkpoint-Computer -Description 'Gimme My C: Space Back' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
        Write-GLog $LogFile 'Restore point created successfully.' 'OK'
        return [pscustomobject]@{ Success = $true; Message = 'Restore point created.' }
    } catch {
        Write-GLog $LogFile ("Failed to create restore point: {0}" -f $_.Exception.Message) 'WARN'
        return [pscustomobject]@{ Success = $false; Message = ("Could not create the restore point: {0}" -f $_.Exception.Message) }
    }
}

function Invoke-CleanupJob {
    param([hashtable]$State, [hashtable]$Payload)
    $log = [string]$Payload.LogFile; $dry = [bool]$Payload.DryRun
    $items = @($Payload.Items)
    $cfg = Get-ProtectionConfig
    $qRoot = if ($Payload.QuarantineRoot) { [string]$Payload.QuarantineRoot } else { Join-Path $cfg.ProgramData 'GimmeMyCSpaceBack\Quarantine' }
    $runId = Get-Date -Format 'yyyyMMdd-HHmmss'
    $qDir = Join-Path $qRoot $runId
    $suffix = 1
    while ([IO.Directory]::Exists($qDir)) { $suffix++; $qDir = Join-Path $qRoot ($runId + '-' + $suffix) }
    $ctx = @{ State = $State; LogFile = $log; DryRun = $dry; Config = $cfg; QuarantineRoot = $qRoot; QuarantineDir = $qDir; Index = 0; Manifest = @() }
    $results = @()
    $restore = [pscustomobject]@{ Requested = [bool]$Payload.CreateRestorePoint; Success = $false; Message = 'Not requested.' }
    Write-GLog $log ("CLEANUP STARTED. dryRun={0}; selected items={1}; createRestorePoint={2}." -f $dry, $items.Count, [bool]$Payload.CreateRestorePoint) 'ACTION'
    if ($Payload.CreateRestorePoint -and -not $dry) {
        Set-JobProgress -State $State -Percent 2 -Status 'Creating a system restore point...'
        $restore = Invoke-RestorePoint -LogFile $log
        $ctx.Manifest = $ctx.Manifest # no-op
    }
    # The Recycle Bin is emptied FIRST so items moved to quarantine in this run are never deleted.
    $ordered = @()
    $ordered += @($items | Where-Object { $_.Action -eq 'EmptyRecycleBin' })
    $ordered += @($items | Where-Object { $_.Action -ne 'EmptyRecycleBin' -and $_.Action -ne 'OpenDiskCleanup' })
    $ordered += @($items | Where-Object { $_.Action -eq 'OpenDiskCleanup' })
    $total = [Math]::Max(1, $ordered.Count); $idx = 0; $cancelled = $false
    foreach ($it in $ordered) {
        if ($State.CancelRequested) { $cancelled = $true; break }
        $idx++
        Set-JobProgress -State $State -Percent (5 + (($idx - 1) * 90.0 / $total)) -Status ("Processing: {0}" -f $it.Name)
        try {
            $r = Invoke-CleanupItem -Item $it -Context $ctx -State $State
            $results += $r
            if ($r.Cancelled) { $cancelled = $true; break }
        } catch [OperationCanceledException] {
            $cancelled = $true; break
        } catch {
            $stats = New-CleanupStats
            $stats.Skipped++
            Write-GLog $log ("ERROR on item '{0}': {1}" -f $it.Name, $_.Exception.Message) 'ERROR'
            $results += New-CleanupResult -Item $it -Stats $stats -Success $false -Skipped $true -Message ("Error: {0}" -f $_.Exception.Message) -DryRun $dry
        }
    }
    $manifestPath = ''
    if (-not $dry -and $ctx.Manifest.Count -gt 0) {
        try {
            if (-not [IO.Directory]::Exists($qDir)) { [void][IO.Directory]::CreateDirectory($qDir) }
            $manifestPath = Join-Path $qDir 'manifest.json'
            $json = [pscustomobject]@{ CreatedAt = (Get-Date).ToString('o'); Computer = $env:COMPUTERNAME; User = $env:USERNAME; Items = $ctx.Manifest } | ConvertTo-Json -Depth 6
            [IO.File]::WriteAllText($manifestPath, $json, [Text.Encoding]::UTF8)
        } catch { Write-GLog $log ("Failed to write quarantine manifest: {0}" -f $_.Exception.Message) 'WARN' }
    }
    $freed = [int64]0; $deferred = [int64]0; $removedFiles = 0; $removedDirs = 0; $skippedCount = 0; $succeeded = 0; $failed = 0
    foreach ($r in $results) {
        $freed += $r.FreedBytes; $deferred += $r.DeferredBytes; $removedFiles += $r.RemovedFiles; $removedDirs += $r.RemovedDirs; $skippedCount += $r.SkippedCount
        if ($r.Success) { $succeeded++ } else { $failed++ }
    }
    $quarDirOut = if (-not $dry -and $ctx.Manifest.Count -gt 0) { $qDir } else { '' }
    $summary = [pscustomobject]@{
        DryRun = $dry; Cancelled = $cancelled; RestorePoint = $restore; Results = @($results); FreedBytes = $freed; DeferredBytes = $deferred
        RemovedFiles = $removedFiles; RemovedDirs = $removedDirs; SkippedCount = $skippedCount; Succeeded = $succeeded; Failed = $failed
        QuarantineDir = $quarDirOut; QuarantinePlannedDir = $qDir; ManifestPath = $manifestPath; LogFile = $log
    }
    $State.Result = $summary
    $State.Done = $true
    $level = if ($failed -gt 0 -or $cancelled) { 'WARN' } else { 'OK' }
    Write-GLog $log ("CLEANUP {0}. dryRun={1}; freedNow={2}; quarantined={3}; filesRemoved={4}; dirsRemoved={5}; skipped={6}; succeeded={7}; failed={8}; quarantine={9}." -f $(if ($cancelled) { 'CANCELLED' } else { 'COMPLETED' }), $dry, (Format-Bytes $freed), (Format-Bytes $deferred), $removedFiles, $removedDirs, $skippedCount, $succeeded, $failed, $(if ($quarDirOut) { $quarDirOut } else { $qDir })) $level
}

# ----------------------------- WPF interface -----------------------------

$script:WorkerFunctionNames = @(
    'Write-GLog','Format-Bytes','Convert-SizeTextToBytes','Get-NormalizedPath','Test-IsPathInside','Test-IsReparsePoint','Test-PathHasReparsePoint',
    'Get-KnownUserFolder','Get-ProtectionConfig','Test-PathSafeForRemoval','Get-SafeTreeStats','Get-SafeDirectories','Get-SafeFiles','Get-FreeSpaceC',
    'ConvertTo-NormalizedName','Get-NameTokens','New-ScanItem','Set-JobProgress','Assert-NotCancelled','Invoke-ExternalProcess','Get-TargetsStats',
    'New-CacheFolderItem','New-FileListItem','Invoke-ScanTemps','Invoke-ScanLogsAndDumps','Invoke-ScanBrowserCaches','Invoke-ScanAppAndLauncherCaches',
    'Invoke-ScanGpuCaches','Invoke-ScanWindowsUpdate','Invoke-ScanWindowsOldAndRecycleBin','Get-DismAnalysis','Invoke-ScanWinSxS','Invoke-ScanDevCaches',
    'Get-InstalledAppInventory','Test-FolderMatchesInstalled','Get-SoftwareRegistryNames','Invoke-ScanLeftovers','Get-PersonalFilesForAnalysis',
    'Get-FileSha256','Invoke-ScanLargeAndDuplicates','Invoke-ScanOldInstallers','Invoke-ScanHibernation','Invoke-ScanJob',
    'Remove-FileSafely','Remove-DirectoryTreeSafely','New-CleanupStats','New-CleanupResult','Move-ToQuarantine','Invoke-CleanupItem',
    'Invoke-RestorePoint','Invoke-CleanupJob'
)
$script:CategoryOrder = @(
    'Temporary files & thumbnails','Logs & dumps','Browser caches','App & launcher caches','GPU driver caches',
    'Windows Update & Delivery Optimization','Windows.old & Recycle Bin','WinSxS (DISM)','Developer caches','Uninstalled app leftovers',
    'Large files','Duplicates','Old installers','Hibernation'
)
$script:CategoryDescriptions = @{
    'ALL' = 'Review all items. Click the Size or Risk column headers to sort. Only Low risk items are pre-selected; "No" items are blocked.'
    'Temporary files & thumbnails' = 'User and system TEMP, Explorer thumbnails (thumbcache). They are disposable and recreated automatically; files in use are ignored.'
    'Logs & dumps' = 'Windows Error Reporting reports, CrashDumps, minidumps, LiveKernelReports, MEMORY.DMP and old CBS/DISM logs. System dumps are marked "With care" because they help investigate current crashes.'
    'Browser caches' = 'Only Cache_Data, Code Cache, GPUCache (Chrome/Edge/Brave/Vivaldi/Chromium) and cache2 (Firefox). Passwords, cookies, history and bookmarks are never targeted.'
    'App & launcher caches' = 'Interface caches for Discord, Slack, Teams, Zoom, Spotify and launchers (Steam, Epic, Battle.net, EA). Games, saves, accounts and credentials are not touched.'
    'GPU driver caches' = 'D3DSCache and NVIDIA/AMD/Intel shader caches. Games may recompile shaders on first run; drivers and settings remain.'
    'Windows Update & Delivery Optimization' = 'Windows Update downloads and Delivery Optimization cache. Installed updates are not removed; files in use are ignored.'
    'Windows.old & Recycle Bin' = 'Windows.old is handled only by opening the official Disk Cleanup. Emptying the Recycle Bin is permanent, is never pre-checked and runs before any new item goes to quarantine.'
    'WinSxS (DISM)' = 'Official DISM only: read-only analysis and, if recommended, /StartComponentCleanup without /ResetBase. It is irreversible, is not pre-selected and requires extra confirmation.'
    'Developer caches' = 'npm, pip, NuGet, Gradle, Yarn, Go, Cargo and Docker build cache (via docker builder prune). Source code, projects and Docker volumes are not touched. Helpful extras: Go, Cargo, Yarn and NuGet HTTP cache.'
    'Uninstalled app leftovers' = 'Third-party folders in AppData, ProgramData and Program Files without a corresponding installed app. Certainty (Medium/Low) and reason are shown; they go to quarantine, never direct deletion.'
    'Large files' = 'Files of 500 MB or more in personal folders (Downloads, Documents, Desktop, Pictures, Videos, Music). They go to quarantine; you decide which ones.'
    'Duplicates' = 'Copies with the same size and SHA-256 in personal folders (>= 50 MB). The oldest copy is kept; the extras go to quarantine.'
    'Old installers' = 'Installers (.exe, .msi, .iso etc.) in Downloads older than 30 days. They go to quarantine so you can restore them if still needed.'
    'Hibernation' = 'hiberfil.sys via "powercfg /h off". Frees space, but disables hibernation and Fast Startup; reversible with "powercfg /h on".'
}

$script:UiXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Gimme My C: Space Back" Height="800" Width="1440" MinHeight="680" MinWidth="1180"
        WindowStartupLocation="CenterScreen" Background="#08090A" Foreground="#ECEDEF" FontFamily="Segoe UI" FontSize="12">
  <Window.Resources>
    <LinearGradientBrush x:Key="WindowBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#17191C" Offset="0"/>
      <GradientStop Color="#0C0D0F" Offset="0.45"/>
      <GradientStop Color="#070809" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="HeaderBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#1D2024" Offset="0"/>
      <GradientStop Color="#111316" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="SidebarBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#15171A" Offset="0"/>
      <GradientStop Color="#0B0C0E" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="CardBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#16181B" Offset="0"/>
      <GradientStop Color="#101214" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="HeaderCellBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#1A1C20" Offset="0"/>
      <GradientStop Color="#121417" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="PrimaryBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#F4F5F6" Offset="0"/>
      <GradientStop Color="#C6C9CE" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="SecondaryBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#24272B" Offset="0"/>
      <GradientStop Color="#17191C" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="DangerBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#2B2D31" Offset="0"/>
      <GradientStop Color="#191B1E" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="TileBg" StartPoint="0,0" EndPoint="1,1">
      <GradientStop Color="#2B2F35" Offset="0"/>
      <GradientStop Color="#141619" Offset="0.55"/>
      <GradientStop Color="#070809" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="RingBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#F7F7F8" Offset="0"/>
      <GradientStop Color="#989CA3" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="ArrowBg" StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#F1F2F3" Offset="0"/>
      <GradientStop Color="#C4C7CC" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="ProgressBg" StartPoint="0,0" EndPoint="1,0">
      <GradientStop Color="#6E737A" Offset="0"/>
      <GradientStop Color="#F2F3F4" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="SidebarSelectedBg" StartPoint="0,0" EndPoint="1,0">
      <GradientStop Color="#2B2E33" Offset="0"/>
      <GradientStop Color="#1D2023" Offset="1"/>
    </LinearGradientBrush>

    <Style x:Key="PrimaryButton" TargetType="Button">
      <Setter Property="Background" Value="{StaticResource PrimaryBg}"/><Setter Property="Foreground" Value="#0A0B0C"/>
      <Setter Property="BorderBrush" Value="#E6E7E9"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="15,8"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="FontSize" Value="12"/>
      <Setter Property="Cursor" Value="Hand"/><Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Button">
        <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
          <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="True"/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Opacity" Value="0.88"/></Trigger>
          <Trigger Property="IsPressed" Value="True"><Setter TargetName="Bd" Property="Opacity" Value="0.7"/></Trigger>
          <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.3"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style x:Key="SecondaryButton" TargetType="Button">
      <Setter Property="Background" Value="{StaticResource SecondaryBg}"/><Setter Property="Foreground" Value="#E2E3E5"/>
      <Setter Property="BorderBrush" Value="#363A3F"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="13,8"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="FontSize" Value="12"/>
      <Setter Property="Cursor" Value="Hand"/><Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Button">
        <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
          <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="True"/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="#26292D"/><Setter TargetName="Bd" Property="BorderBrush" Value="#4A4E54"/></Trigger>
          <Trigger Property="IsPressed" Value="True"><Setter TargetName="Bd" Property="Opacity" Value="0.75"/></Trigger>
          <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.35"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style x:Key="DangerButton" TargetType="Button" BasedOn="{StaticResource SecondaryButton}">
      <Setter Property="Background" Value="{StaticResource DangerBg}"/><Setter Property="Foreground" Value="#E8E9EB"/><Setter Property="BorderBrush" Value="#3F4348"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Button">
        <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
          <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="True"/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="#2E3135"/><Setter TargetName="Bd" Property="BorderBrush" Value="#555A60"/></Trigger>
          <Trigger Property="IsPressed" Value="True"><Setter TargetName="Bd" Property="Opacity" Value="0.75"/></Trigger>
          <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.35"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style x:Key="DarkCheckBox" TargetType="CheckBox">
      <Setter Property="Foreground" Value="#D6D8DC"/><Setter Property="FontSize" Value="12"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="VerticalAlignment" Value="Center"/><Setter Property="Margin" Value="0,0,18,0"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="CheckBox">
        <StackPanel Orientation="Horizontal" Background="Transparent">
          <Border x:Name="Box" Width="16" Height="16" CornerRadius="3" Background="#0F1113" BorderBrush="#474B51" BorderThickness="1" VerticalAlignment="Center">
            <Path x:Name="Check" Data="M 3,8 L 6.5,11.5 L 13,4.5" Stroke="#0A0B0C" StrokeThickness="2" Visibility="Collapsed" StrokeStartLineCap="Round" StrokeEndLineCap="Round"/>
          </Border>
          <ContentPresenter Margin="7,0,0,0" VerticalAlignment="Center"/>
        </StackPanel>
        <ControlTemplate.Triggers>
          <Trigger Property="IsChecked" Value="True"><Setter TargetName="Box" Property="Background" Value="#ECEDEF"/><Setter TargetName="Box" Property="BorderBrush" Value="#ECEDEF"/><Setter TargetName="Check" Property="Visibility" Value="Visible"/></Trigger>
          <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.4"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>

    <Style x:Key="SidebarList" TargetType="ListBox">
      <Setter Property="Background" Value="Transparent"/><Setter Property="BorderThickness" Value="0"/><Setter Property="Foreground" Value="#A6AAB0"/>
      <Setter Property="ScrollViewer.HorizontalScrollBarVisibility" Value="Disabled"/>
    </Style>
    <Style x:Key="SidebarItem" TargetType="ListBoxItem">
      <Setter Property="Foreground" Value="#A6AAB0"/><Setter Property="Padding" Value="11,8"/><Setter Property="Margin" Value="0,2"/>
      <Setter Property="Cursor" Value="Hand"/><Setter Property="HorizontalContentAlignment" Value="Stretch"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="ListBoxItem">
        <Border x:Name="Bd" Background="Transparent" CornerRadius="6" Padding="{TemplateBinding Padding}">
          <ContentPresenter/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property="IsSelected" Value="True"><Setter TargetName="Bd" Property="Background" Value="{StaticResource SidebarSelectedBg}"/><Setter Property="Foreground" Value="#F3F4F5"/></Trigger>
          <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="#191B1E"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>

    <Style x:Key="DarkGrid" TargetType="DataGrid">
      <Setter Property="Background" Value="#0D0F11"/><Setter Property="Foreground" Value="#D6D8DC"/>
      <Setter Property="BorderBrush" Value="#23262B"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="RowBackground" Value="#111316"/><Setter Property="AlternatingRowBackground" Value="#0E1012"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#1B1E22"/>
      <Setter Property="HeadersVisibility" Value="Column"/><Setter Property="AutoGenerateColumns" Value="False"/>
      <Setter Property="CanUserAddRows" Value="False"/><Setter Property="CanUserDeleteRows" Value="False"/>
      <Setter Property="CanUserReorderColumns" Value="False"/><Setter Property="CanUserResizeRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/><Setter Property="SelectionUnit" Value="FullRow"/>
      <Setter Property="IsReadOnly" Value="True"/><Setter Property="RowHeight" Value="34"/><Setter Property="FontSize" Value="12"/>
    </Style>
    <Style x:Key="DarkHeader" TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="{StaticResource HeaderCellBg}"/><Setter Property="Foreground" Value="#9CA0A7"/>
      <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="FontSize" Value="11"/>
      <Setter Property="Padding" Value="10,9"/><Setter Property="BorderBrush" Value="#23262B"/><Setter Property="BorderThickness" Value="0,0,0,1"/>
      <Setter Property="Cursor" Value="Hand"/>
    </Style>
    <Style x:Key="DarkRow" TargetType="DataGridRow">
      <Setter Property="Background" Value="#111316"/><Setter Property="Foreground" Value="#D6D8DC"/>
      <Style.Triggers>
        <Trigger Property="ItemsControl.AlternationIndex" Value="1"><Setter Property="Background" Value="#0E1012"/></Trigger>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#191C20"/></Trigger>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="#24272C"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="DarkCell" TargetType="DataGridCell">
      <Setter Property="Background" Value="Transparent"/><Setter Property="Foreground" Value="#D6D8DC"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="10,0"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="DataGridCell">
        <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
          <ContentPresenter VerticalAlignment="Center"/>
        </Border>
      </ControlTemplate></Setter.Value></Setter>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="Transparent"/><Setter Property="Foreground" Value="#FFFFFF"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="DarkProgress" TargetType="ProgressBar">
      <Setter Property="Height" Value="5"/><Setter Property="Background" Value="#1B1D21"/><Setter Property="Foreground" Value="{StaticResource ProgressBg}"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="ProgressBar">
        <Grid><Border Background="{TemplateBinding Background}" CornerRadius="3"/>
          <Border x:Name="PART_Track"/>
          <Border x:Name="PART_Indicator" HorizontalAlignment="Left" Background="{TemplateBinding Foreground}" CornerRadius="3"/>
        </Grid>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
  </Window.Resources>

  <Grid Background="{StaticResource WindowBg}">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
    <Border Grid.Row="0" Background="{StaticResource HeaderBg}" BorderBrush="#1F2226" BorderThickness="0,0,0,1" Padding="20,15,24,15">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <StackPanel Grid.Column="0" Orientation="Horizontal" VerticalAlignment="Center">
          <Viewbox x:Name="LogoMark" Width="42" Height="42" VerticalAlignment="Center">
            <Canvas Width="64" Height="64">
              <Rectangle Width="64" Height="64" RadiusX="15" RadiusY="15" Fill="{StaticResource TileBg}"/>
              <Rectangle Canvas.Left="0.8" Canvas.Top="0.8" Width="62.4" Height="62.4" RadiusX="14.3" RadiusY="14.3" Stroke="#26FFFFFF" StrokeThickness="1.2" Fill="Transparent"/>
              <Path Data="M 38.9,22.1 A 14,14 0 1 0 38.9,41.9" Stroke="{StaticResource RingBg}" StrokeThickness="7.5" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Fill="Transparent"/>
              <Path Data="M 50.5,41.5 L 50.5,23.5 M 45.9,28.1 L 50.5,23.5 L 55.1,28.1" Stroke="{StaticResource ArrowBg}" StrokeThickness="4.4" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round" Fill="Transparent"/>
            </Canvas>
          </Viewbox>
          <StackPanel Margin="13,0,0,0" VerticalAlignment="Center">
            <TextBlock Text="Gimme My C: Space Back" FontSize="20" FontWeight="SemiBold" Foreground="#F3F4F5"/>
            <TextBlock Text="Safe cleanup for drive C: — review, select and confirm before any action." Foreground="#858A91" FontSize="11.5" Margin="0,2,0,0"/>
          </StackPanel>
        </StackPanel>
        <StackPanel Grid.Column="1" VerticalAlignment="Center" HorizontalAlignment="Right">
          <TextBlock x:Name="DiskText" Text="C: —" FontSize="13" FontWeight="SemiBold" Foreground="#E4E5E7" HorizontalAlignment="Right"/>
          <TextBlock Text="Administrator  ·  read-only scan" FontSize="11" Foreground="#61666D" HorizontalAlignment="Right" Margin="0,2,0,0"/>
        </StackPanel>
      </Grid>
    </Border>

    <Grid Grid.Row="1">
      <Grid.ColumnDefinitions><ColumnDefinition Width="300"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Border Grid.Column="0" Background="{StaticResource SidebarBg}" BorderBrush="#1E2125" BorderThickness="0,0,1,0" Padding="14,16,14,14">
        <Grid>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <TextBlock Grid.Row="0" Text="Categories" FontSize="11" FontWeight="SemiBold" Foreground="#6C7178" Margin="6,0,0,8"/>
          <ListBox Grid.Row="1" x:Name="CategoriesList" Style="{StaticResource SidebarList}" ItemContainerStyle="{StaticResource SidebarItem}" DisplayMemberPath="Display"/>
          <Border Grid.Row="2" Background="{StaticResource CardBg}" BorderBrush="#22252A" BorderThickness="1" CornerRadius="8" Padding="12,11" Margin="0,10,0,0">
            <StackPanel>
              <TextBlock Text="Safe by default" FontWeight="SemiBold" Foreground="#E4E5E7" FontSize="11.5" Margin="0,0,0,6"/>
              <TextBlock Text="Read-only scan" Foreground="#858A91" FontSize="11" Margin="0,0,0,2"/>
              <TextBlock Text="Never follows junctions or symlinks" Foreground="#858A91" FontSize="11" Margin="0,0,0,2"/>
              <TextBlock Text="Items marked &quot;No&quot; are blocked" Foreground="#858A91" FontSize="11" Margin="0,0,0,2"/>
              <TextBlock Text="Personal and uncertain items go to quarantine" Foreground="#858A91" FontSize="11" Margin="0,0,0,2"/>
              <TextBlock Text="Full log in ProgramData" Foreground="#858A91" FontSize="11"/>
            </StackPanel>
          </Border>
        </Grid>
      </Border>

      <Grid Grid.Column="1" Margin="22,16,22,14">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
          <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <WrapPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,12">
          <Button x:Name="ScanButton" Content="Scan C:" Style="{StaticResource PrimaryButton}" Margin="0,0,8,6"/>
          <Button x:Name="CancelButton" Content="Cancel" Style="{StaticResource DangerButton}" IsEnabled="False" Margin="0,0,18,6"/>
          <CheckBox x:Name="DryRunCheck" Content="Simulation mode (dry run)" Style="{StaticResource DarkCheckBox}" Margin="0,0,18,6" ToolTip="When checked, cleanup only simulates and logs what would be done; nothing is deleted, moved or executed."/>
          <CheckBox x:Name="RestorePointCheck" Content="Create a system restore point" Style="{StaticResource DarkCheckBox}" Margin="0,0,0,6" ToolTip="The restore point does NOT recover personal files, caches or quarantined items. It only helps revert system changes."/>
        </WrapPanel>
        <StackPanel Grid.Row="1" Margin="0,0,0,9">
          <TextBlock x:Name="CategoryTitle" Text="Ready to scan" FontSize="16" FontWeight="SemiBold" Foreground="#F0F1F2"/>
          <TextBlock x:Name="CategoryDesc" Text="Click Scan C:. The scan is read-only and changes nothing." Foreground="#858A91" FontSize="11.5" TextWrapping="Wrap" Margin="0,3,0,0"/>
        </StackPanel>
        <DataGrid Grid.Row="2" x:Name="ItemsGrid" Style="{StaticResource DarkGrid}" AlternationCount="2" IsEnabled="False">
          <DataGrid.Columns>
            <DataGridTemplateColumn Header="Sel." Width="42" CanUserSort="False" CanUserResize="False">
              <DataGridTemplateColumn.CellTemplate>
                <DataTemplate>
                  <CheckBox IsChecked="{Binding Selected, Mode=OneWay}" IsEnabled="{Binding CanSelect, Mode=OneWay}" HorizontalAlignment="Center" VerticalAlignment="Center" Style="{StaticResource DarkCheckBox}" Margin="0" ToolTip="Only items other than 'No' can be checked. Only Low risk items are pre-selected."/>
                </DataTemplate>
              </DataGridTemplateColumn.CellTemplate>
            </DataGridTemplateColumn>
            <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="270" SortMemberPath="Name"/>
            <DataGridTextColumn Header="Size" Binding="{Binding SizeText}" Width="84" SortMemberPath="SizeBytes"/>
            <DataGridTextColumn Header="Risk" Binding="{Binding Risk}" Width="68" SortMemberPath="RiskOrder"/>
            <DataGridTextColumn Header="Can delete?" Binding="{Binding CanDelete}" Width="96" SortMemberPath="CanDelete"/>
            <DataGridTextColumn Header="Recoverable" Binding="{Binding Recoverable}" Width="232" SortMemberPath="Recoverable"/>
            <DataGridTextColumn Header="Category" Binding="{Binding Category}" Width="256" SortMemberPath="Category"/>
          </DataGrid.Columns>
        </DataGrid>
        <Border Grid.Row="3" Background="#0F1113" BorderBrush="#212428" BorderThickness="1" CornerRadius="8" Padding="13,10" Margin="0,10,0,9">
          <ScrollViewer MaxHeight="150" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
            <StackPanel>
              <TextBlock x:Name="DetailTitle" Text="Item details" FontSize="12.5" FontWeight="SemiBold" Foreground="#ECEDEF"/>
              <TextBox x:Name="DetailPath" Text="Select an item in the table to see its path, description, consequence, recoverability and reason." IsReadOnly="True" BorderThickness="0" Background="Transparent" Foreground="#7E838A" FontFamily="Consolas" FontSize="10.5" TextWrapping="Wrap" Margin="0,4,0,0" Padding="0" IsTabStop="False" VerticalScrollBarVisibility="Disabled" HorizontalScrollBarVisibility="Disabled"/>
              <TextBlock x:Name="DetailWhat" Foreground="#C9CCD1" FontSize="11.5" TextWrapping="Wrap" Margin="0,4,0,0"/>
              <TextBlock x:Name="DetailMeta" Foreground="#AEB2B8" FontSize="11" TextWrapping="Wrap" Margin="0,4,0,0"/>
              <TextBlock x:Name="DetailConsequence" Foreground="#B8BBC0" FontSize="11.5" TextWrapping="Wrap" Margin="0,3,0,0"/>
              <TextBlock x:Name="DetailReason" Foreground="#7E838A" FontSize="11" FontStyle="Italic" TextWrapping="Wrap" Margin="0,3,0,0"/>
            </StackPanel>
          </ScrollViewer>
        </Border>
        <Border Grid.Row="4" BorderBrush="#1D2024" BorderThickness="0,1,0,0" Padding="0,11,0,0">
          <Grid>
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <StackPanel Grid.Column="0" VerticalAlignment="Center">
              <TextBlock x:Name="SelectedSummary" Text="0 items selected" Foreground="#D6D8DC" FontSize="12" FontWeight="SemiBold"/>
              <TextBlock x:Name="SelectedTotalText" Text="Total to free (estimated): 0 B" Foreground="#F1F2F3" FontSize="15" FontWeight="Bold" Margin="0,1,0,0"/>
            </StackPanel>
            <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
              <Button x:Name="SelectRecommendedButton" Content="Select recommended" Style="{StaticResource SecondaryButton}" IsEnabled="False" ToolTip="Checks only allowed Low risk items (same as the initial selection)."/>
              <Button x:Name="ClearSelectionButton" Content="Clear selection" Style="{StaticResource SecondaryButton}" IsEnabled="False"/>
              <Button x:Name="CleanButton" Content="Clean selected..." Style="{StaticResource PrimaryButton}" IsEnabled="False" Margin="4,0,0,0"/>
            </StackPanel>
          </Grid>
        </Border>
        <StackPanel Grid.Row="5" Margin="0,11,0,0">
          <TextBlock x:Name="StatusText" Text="Waiting for scan." Foreground="#7E838A" FontSize="11" Margin="0,0,0,6" TextTrimming="CharacterEllipsis"/>
          <ProgressBar x:Name="Progress" Style="{StaticResource DarkProgress}" Minimum="0" Maximum="100" Value="0"/>
        </StackPanel>
      </Grid>
    </Grid>
  </Grid>
</Window>
'@

function Get-UiBrush {
    param([string]$Hex)
    return [Windows.Media.BrushConverter]::new().ConvertFromString($Hex)
}

function New-TextBlock {
    param([string]$Text, [double]$Size = 12, [string]$Color = '#DADCE0', [string]$Weight = 'Normal', [double]$Top = 0, [double]$Bottom = 0, [bool]$Wrap = $true)
    $tb = New-Object Windows.Controls.TextBlock
    $tb.Text = $Text; $tb.FontSize = $Size; $tb.Foreground = Get-UiBrush $Color; $tb.FontWeight = [Windows.FontWeights]::$Weight
    $tb.TextWrapping = if ($Wrap) { 'Wrap' } else { 'NoWrap' }
    $tb.Margin = New-Object Windows.Thickness(0, $Top, 0, $Bottom)
    return $tb
}

function Get-NewSessionLogFile {
    $dirs = @((Join-Path $env:ProgramData 'GimmeMyCSpaceBack\Logs'), (Join-Path $env:LOCALAPPDATA 'GimmeMyCSpaceBack\Logs'))
    foreach ($d in $dirs) {
        try {
            if (-not [IO.Directory]::Exists($d)) { [void][IO.Directory]::CreateDirectory($d) }
            $probe = Join-Path $d ('.probe_' + [guid]::NewGuid().ToString('N'))
            [IO.File]::WriteAllText($probe, '')
            Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
            return (Join-Path $d ('gimme_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.log'))
        } catch { }
    }
    return ''
}

function Update-DiskInfo {
    try {
        $d = [IO.DriveInfo]::new('C')
        $script:DiskText.Text = 'C: {0} free of {1}' -f (Format-Bytes $d.AvailableFreeSpace), (Format-Bytes $d.TotalSize)
    } catch { $script:DiskText.Text = 'C: information unavailable' }
}

function Set-UiBusy {
    param([bool]$Busy)
    $script:IsBusy = $Busy
    $script:ScanButton.IsEnabled = -not $Busy
    $script:CancelButton.IsEnabled = $Busy
    $script:DryRunCheck.IsEnabled = -not $Busy
    $script:RestorePointCheck.IsEnabled = -not $Busy
    $hasItems = ($script:AllItems.Count -gt 0)
    $script:SelectRecommendedButton.IsEnabled = (-not $Busy) -and $hasItems
    $script:ClearSelectionButton.IsEnabled = (-not $Busy) -and $hasItems
    $script:ItemsGrid.IsEnabled = (-not $Busy) -and $script:HasScanned
    Update-Totals
}

function Update-Totals {
    $selected = @($script:AllItems | Where-Object { $_.Selected -and $_.CanSelect })
    $bytes = [int64]0; foreach ($s in $selected) { $bytes += [int64]$s.Bytes }
    $script:SelectedSummary.Text = '{0} item(s) selected out of {1}' -f $selected.Count, $script:AllItems.Count
    $script:SelectedTotalText.Text = 'Total to free (estimated): {0}' -f (Format-Bytes $bytes)
    $script:CleanButton.IsEnabled = (-not $script:IsBusy) -and ($selected.Count -gt 0) -and $script:HasScanned
    if ($script:DryRunCheck.IsChecked -eq $true) { $script:CleanButton.Content = 'Simulate cleanup...' } else { $script:CleanButton.Content = 'Clean selected...' }
}

function Update-CategoryHeader {
    $key = if ($script:CurrentCategoryKey) { $script:CurrentCategoryKey } else { 'ALL' }
    $desc = $script:CategoryDescriptions[$key]
    if (-not $desc) { $desc = $script:CategoryDescriptions['ALL'] }
    if ($script:HasScanned) {
        $script:CategoryTitle.Text = if ($key -eq 'ALL') { 'All items' } else { $key }
        $script:CategoryDesc.Text = $desc
    } else {
        $script:CategoryTitle.Text = 'Ready to scan'
        $script:CategoryDesc.Text = 'Click Scan C:. The scan is read-only and changes nothing. Extra categories include WER/dumps, GPU shaders, launcher caches, Yarn/Go/Cargo and the NuGet HTTP cache.'
    }
}

function Update-DataGridView {
    $script:ViewItems.Clear()
    $key = if ($script:CurrentCategoryKey) { $script:CurrentCategoryKey } else { 'ALL' }
    foreach ($it in $script:AllItems) {
        if ($key -eq 'ALL' -or $it.Category -eq $key) { $script:ViewItems.Add($it) | Out-Null }
    }
    $script:ItemsGrid.SelectedIndex = -1
    Update-DetailPanel
    Update-Totals
}

function Update-DetailPanel {
    $it = $script:ItemsGrid.SelectedItem
    if (-not $it) {
        $script:DetailTitle.Text = 'Item details'
        $script:DetailPath.Text = 'Select an item in the table to see its path, description, consequence, recoverability and reason.'
        $script:DetailWhat.Text = ''; $script:DetailMeta.Text = ''; $script:DetailConsequence.Text = ''; $script:DetailReason.Text = ''
        return
    }
    $script:DetailTitle.Text = '{0}  ·  {1}' -f $it.Name, $it.Category
    $script:DetailPath.Text = [string]$it.Path
    $script:DetailWhat.Text = 'What it is: ' + [string]$it.What
    $script:DetailMeta.Text = 'Can delete: {0}   |   Risk: {1}   |   Size: {2}   |   Recoverable: {3}' -f $it.CanDelete, $it.Risk, $it.SizeText, $it.Recoverable
    $consequence = 'Consequence of deleting: ' + [string]$it.Consequence
    if ($it.ExtraInfo) { $consequence += '  ' + [string]$it.ExtraInfo }
    $script:DetailConsequence.Text = $consequence
    $script:DetailReason.Text = 'Certainty: {0}  ·  Reason (suspicion/rule): {1}' -f $it.Certainty, $it.Reason
}

function Update-CategoryList {
    $script:CategoryItems.Clear()
    $allCount = $script:AllItems.Count; $allBytes = [int64]0; foreach ($i in $script:AllItems) { $allBytes += [int64]$i.Bytes }
    $script:CategoryItems.Add([pscustomobject]@{ Key = 'ALL'; Display = ("All items`n{0} item(s)  ·  {1}" -f $allCount, (Format-Bytes $allBytes)) }) | Out-Null
    foreach ($cat in $script:CategoryOrder) {
        $arr = @($script:AllItems | Where-Object { $_.Category -eq $cat })
        if ($arr.Count -eq 0) { continue }
        $b = [int64]0; foreach ($i in $arr) { $b += [int64]$i.Bytes }
        $script:CategoryItems.Add([pscustomobject]@{ Key = $cat; Display = ("{0}`n{1} item(s)  ·  {2}" -f $cat, $arr.Count, (Format-Bytes $b)) }) | Out-Null
    }
    if ($script:CategoryItems.Count -gt 0) { $script:CategoriesList.SelectedIndex = 0 }
}

function Update-GridNameColumn {
    if (-not $script:ItemsGrid -or $script:ItemsGrid.Columns.Count -lt 2) { return }
    $fixed = [double]0
    for ($i = 0; $i -lt $script:ItemsGrid.Columns.Count; $i++) {
        if ($i -ne 1) { $fixed += [double]$script:ItemsGrid.Columns[$i].Width.Value }
    }
    # Reserve space for the border and the vertical scrollbar so the grid does not show a horizontal scrollbar.
    $w = [Math]::Max(180.0, [double]$script:ItemsGrid.ActualWidth - 26.0 - $fixed)
    $script:ItemsGrid.Columns[1].Width = [Windows.Controls.DataGridLength]::new($w, [Windows.Controls.DataGridLengthUnitType]::Pixel)
}

function Show-ConfirmDialog {
    param([object[]]$SelectedItems, [bool]$DryRun, [bool]$CreateRestorePoint)
    $script:ConfirmDialogResult = $false
    $script:ConfirmIrrevCheck = $null
    $dlg = New-Object Windows.Window
    $dlg.Title = 'Confirm cleanup — Gimme My C: Space Back'
    $dlg.Width = 680; $dlg.SizeToContent = 'Height'; $dlg.MaxHeight = 760; $dlg.MinHeight = 420
    $dlg.WindowStartupLocation = 'CenterOwner'; $dlg.ResizeMode = 'NoResize'; $dlg.ShowInTaskbar = $false
    $dlg.Background = Get-UiBrush '#0A0B0C'; $dlg.Foreground = Get-UiBrush '#DADCE0'; $dlg.FontFamily = [Windows.Media.FontFamily]::new('Segoe UI'); $dlg.FontSize = 12
    $dlg.Owner = $script:Window
    $script:ConfirmDialogWindow = $dlg

    $root = New-Object Windows.Controls.DockPanel
    $root.Background = Get-UiBrush '#0A0B0C'
    $btnPanel = New-Object Windows.Controls.StackPanel
    $btnPanel.Orientation = 'Horizontal'; $btnPanel.HorizontalAlignment = 'Right'
    $btnPanel.Margin = New-Object Windows.Thickness(22, 12, 22, 18)
    [Windows.Controls.DockPanel]::SetDock($btnPanel, 'Bottom')

    $cancel = New-Object Windows.Controls.Button
    $cancel.Content = 'Cancel'; $cancel.Style = $script:Window.FindResource('SecondaryButton'); $cancel.MinWidth = 100
    $cancel.Add_Click({ $script:ConfirmDialogResult = $false; $script:ConfirmDialogWindow.DialogResult = $false })
    $confirm = New-Object Windows.Controls.Button
    $confirm.Content = if ($DryRun) { 'Simulate cleanup' } else { 'Confirm cleanup' }
    $confirm.Style = $script:Window.FindResource('PrimaryButton'); $confirm.MinWidth = 150
    $confirm.Add_Click({ $script:ConfirmDialogResult = $true; $script:ConfirmDialogWindow.DialogResult = $true })
    [void]$btnPanel.Children.Add($cancel); [void]$btnPanel.Children.Add($confirm)
    $script:ConfirmButton = $confirm

    $scroll = New-Object Windows.Controls.ScrollViewer
    $scroll.VerticalScrollBarVisibility = 'Auto'; $scroll.HorizontalScrollBarVisibility = 'Disabled'; $scroll.MaxHeight = 580
    $panel = New-Object Windows.Controls.StackPanel
    $panel.Margin = New-Object Windows.Thickness(24, 20, 24, 8)

    [void]$panel.Children.Add((New-TextBlock -Text 'Confirm cleanup' -Size 22 -Color '#ECEDEF' -Weight 'Bold' -Bottom 4))
    if ($DryRun) {
        [void]$panel.Children.Add((New-TextBlock -Text 'SIMULATION MODE (DRY RUN): nothing will be deleted, moved or executed. Only a report of what would be done will be generated.' -Size 12.5 -Color '#C6C9CE' -Weight 'SemiBold' -Bottom 10))
    } else {
        [void]$panel.Children.Add((New-TextBlock -Text 'Review the summary below. Nothing has been deleted yet. Cleanup only starts after you click Confirm cleanup.' -Size 12.5 -Color '#B5B8BE' -Bottom 10))
    }

    $totalBytes = [int64]0; $qBytes = [int64]0; $irreversible = @()
    foreach ($it in $SelectedItems) {
        $totalBytes += [int64]$it.Bytes
        if ($it.Action -eq 'QuarantinePaths') { $qBytes += [int64]$it.Bytes }
        if ($it.Irreversible) { $irreversible += $it }
    }
    $low = @($SelectedItems | Where-Object { $_.Risk -eq 'Low' }).Count
    $med = @($SelectedItems | Where-Object { $_.Risk -eq 'Medium' }).Count
    $high = @($SelectedItems | Where-Object { $_.Risk -eq 'High' }).Count
    $riskText = 'Risk: {0} low · {1} medium · {2} high    |    Items: {3}    |    Estimated total: {4}' -f $low, $med, $high, $SelectedItems.Count, (Format-Bytes $totalBytes)
    [void]$panel.Children.Add((New-TextBlock -Text $riskText -Size 13 -Color '#EFEFF1' -Weight 'SemiBold' -Bottom 4))
    if ($qBytes -gt 0) {
        [void]$panel.Children.Add((New-TextBlock -Text ("Of this total, {0} will be MOVED to quarantine (recoverable) and only free space on C: after you empty the quarantine. Estimated immediate freeing: {1}." -f (Format-Bytes $qBytes), (Format-Bytes ([Math]::Max([int64]0, $totalBytes - $qBytes)))) -Size 12 -Color '#7F848B' -Bottom 8))
    }
    if ($med -gt 0 -or $high -gt 0) {
        [void]$panel.Children.Add((New-TextBlock -Text ('Warning: you selected {0} medium/high risk item(s). They were NOT pre-selected; make sure you understand the consequences described in the table.' -f ($med + $high)) -Size 12 -Color '#C6C9CE' -Bottom 8))
    }

    # Summary by category
    [void]$panel.Children.Add((New-TextBlock -Text 'Summary by category' -Size 13 -Color '#ECEDEF' -Weight 'SemiBold' -Top 4 -Bottom 4))
    foreach ($g in @($SelectedItems | Group-Object Category | Sort-Object Name)) {
        $gb = [int64]0; foreach ($x in $g.Group) { $gb += [int64]$x.Bytes }
        [void]$panel.Children.Add((New-TextBlock -Text ('• {0}: {1} item(s), {2}' -f $g.Name, $g.Count, (Format-Bytes $gb)) -Size 12 -Color '#B5B8BE' -Bottom 1))
    }

    [void]$panel.Children.Add((New-TextBlock -Text 'Important notices' -Size 13 -Color '#C6C9CE' -Weight 'SemiBold' -Top 10 -Bottom 4))
    if ($DryRun) {
        [void]$panel.Children.Add((New-TextBlock -Text '• Simulation mode: no file, folder, Recycle Bin, DISM, powercfg, Docker or restore point will be touched.' -Size 12 -Color '#B5B8BE' -Bottom 2))
    }
    if ($CreateRestorePoint -and -not $DryRun) {
        [void]$panel.Children.Add((New-TextBlock -Text '• Restore point: it will be requested before the actions. It does NOT recover personal files, caches, Recycle Bin items or quarantined items.' -Size 12 -Color '#B5B8BE' -Bottom 2))
    } else {
        [void]$panel.Children.Add((New-TextBlock -Text '• Restore point: it will not be created. If you want one, cancel and check the option before continuing. A restore point does not recover personal files.' -Size 12 -Color '#7F848B' -Bottom 2))
    }
    if ($qBytes -gt 0) {
        [void]$panel.Children.Add((New-TextBlock -Text '• Personal files, duplicates, old installers and uncertain leftovers go to quarantine in C:\ProgramData\GimmeMyCSpaceBack\Quarantine, with a manifest for restoration. They are never permanently deleted.' -Size 12 -Color '#B5B8BE' -Bottom 2))
    }
    if (@($SelectedItems | Where-Object { $_.Action -eq 'EmptyRecycleBin' }).Count -gt 0) {
        [void]$panel.Children.Add((New-TextBlock -Text '• Empty Recycle Bin: the CURRENT contents of the C: Recycle Bin will be permanently deleted. This action runs BEFORE any item goes to quarantine, so new items are not affected.' -Size 12 -Color '#E2E3E6' -Bottom 2))
    }
    if (@($SelectedItems | Where-Object { $_.Action -eq 'OpenDiskCleanup' }).Count -gt 0) {
        [void]$panel.Children.Add((New-TextBlock -Text '• Windows.old: the utility only opens the official Disk Cleanup. You will need to select "Previous Windows installations" and confirm in the Windows tool; nothing is deleted by this utility.' -Size 12 -Color '#B5B8BE' -Bottom 2))
    }
    if (@($SelectedItems | Where-Object { $_.Action -eq 'DismCleanup' }).Count -gt 0) {
        [void]$panel.Children.Add((New-TextBlock -Text '• WinSxS/DISM: runs Dism /Online /Cleanup-Image /StartComponentCleanup (without /ResetBase). The cleanup is irreversible and may take a while; it cannot be undone.' -Size 12 -Color '#E2E3E6' -Bottom 2))
    }
    if (@($SelectedItems | Where-Object { $_.Action -eq 'DisableHibernate' }).Count -gt 0) {
        [void]$panel.Children.Add((New-TextBlock -Text '• Hibernation: "powercfg /h off" disables hibernation and Fast Startup. Reversible with "powercfg /h on".' -Size 12 -Color '#B5B8BE' -Bottom 2))
    }
    if (@($SelectedItems | Where-Object { $_.Action -eq 'DockerPrune' }).Count -gt 0) {
        [void]$panel.Children.Add((New-TextBlock -Text '• Docker: runs "docker builder prune -f" (build cache only). Images, containers, volumes and networks are not removed.' -Size 12 -Color '#B5B8BE' -Bottom 2))
    }
    [void]$panel.Children.Add((New-TextBlock -Text '• Files in use or without permission are skipped and written to the log; the program does not hang.' -Size 12 -Color '#7F848B' -Bottom 2))

    if ($irreversible.Count -gt 0) {
        [void]$panel.Children.Add((New-TextBlock -Text ('Selected irreversible actions: ' + (($irreversible | ForEach-Object { $_.Name }) -join '; ')) -Size 12 -Color '#E2E3E6' -Weight 'SemiBold' -Top 10 -Bottom 4))
        $irrevCheck = New-Object Windows.Controls.CheckBox
        $irrevCheck.Content = 'I understand that the selected irreversible actions cannot be undone and I want to continue.'
        $irrevCheck.Style = $script:Window.FindResource('DarkCheckBox'); $irrevCheck.Margin = New-Object Windows.Thickness(0, 4, 0, 4); $irrevCheck.IsChecked = $false
        $irrevCheck.Add_Checked({ if ($script:ConfirmButton) { $script:ConfirmButton.IsEnabled = $true } })
        $irrevCheck.Add_Unchecked({ if ($script:ConfirmButton) { $script:ConfirmButton.IsEnabled = $false } })
        $confirm.IsEnabled = $false
        $script:ConfirmIrrevCheck = $irrevCheck
        [void]$panel.Children.Add($irrevCheck)
    }

    $scroll.Content = $panel
    [void]$root.Children.Add($btnPanel)
    [void]$root.Children.Add($scroll)
    $dlg.Content = $root
    [void]$dlg.ShowDialog()
    $script:ConfirmDialogWindow = $null
    return [bool]$script:ConfirmDialogResult
}

function Show-ResultDialog {
    param($Summary)
    $dlg = New-Object Windows.Window
    $script:ResultDialogWindow = $dlg
    $dlg.Title = 'Summary — Gimme My C: Space Back'
    $dlg.Width = 740; $dlg.SizeToContent = 'Height'; $dlg.MaxHeight = 780; $dlg.MinHeight = 380
    $dlg.WindowStartupLocation = 'CenterOwner'; $dlg.ResizeMode = 'NoResize'; $dlg.ShowInTaskbar = $false
    $dlg.Background = Get-UiBrush '#0A0B0C'; $dlg.Foreground = Get-UiBrush '#DADCE0'; $dlg.FontFamily = [Windows.Media.FontFamily]::new('Segoe UI'); $dlg.FontSize = 12
    $dlg.Owner = $script:Window
    $root = New-Object Windows.Controls.DockPanel; $root.Background = Get-UiBrush '#0A0B0C'
    $btnPanel = New-Object Windows.Controls.StackPanel; $btnPanel.Orientation = 'Horizontal'; $btnPanel.HorizontalAlignment = 'Right'
    $btnPanel.Margin = New-Object Windows.Thickness(22, 12, 22, 18)
    [Windows.Controls.DockPanel]::SetDock($btnPanel, 'Bottom')
    $close = New-Object Windows.Controls.Button; $close.Content = 'Close'; $close.Style = $script:Window.FindResource('PrimaryButton'); $close.MinWidth = 110
    $close.Add_Click({ param($s, $e) $w = [Windows.Window]::GetWindow($s); $w.Close() })
    [void]$btnPanel.Children.Add($close)
    $scroll = New-Object Windows.Controls.ScrollViewer; $scroll.VerticalScrollBarVisibility = 'Auto'; $scroll.HorizontalScrollBarVisibility = 'Disabled'; $scroll.MaxHeight = 600
    $panel = New-Object Windows.Controls.StackPanel; $panel.Margin = New-Object Windows.Thickness(24, 20, 24, 8)

    $isDry = [bool]$Summary.DryRun
    $isCancel = [bool]$Summary.Cancelled
    $title = if ($isCancel) { 'Cleanup cancelled' } elseif ($isDry) { 'Simulation complete' } else { 'Cleanup complete' }
    [void]$panel.Children.Add((New-TextBlock -Text $title -Size 22 -Color '#ECEDEF' -Weight 'Bold' -Bottom 4))
    if ($isDry) {
        [void]$panel.Children.Add((New-TextBlock -Text 'SIMULATION MODE: no file was deleted or moved and no command was executed. The numbers below are estimates of what would have happened.' -Size 12.5 -Color '#C6C9CE' -Weight 'SemiBold' -Bottom 8))
        [void]$panel.Children.Add((New-TextBlock -Text ('Would free now (estimate): ' + (Format-Bytes $Summary.FreedBytes)) -Size 20 -Color '#ECEDEF' -Weight 'Bold' -Bottom 2))
        if ($Summary.DeferredBytes -gt 0) { [void]$panel.Children.Add((New-TextBlock -Text ('Would go to quarantine (estimate): ' + (Format-Bytes $Summary.DeferredBytes)) -Size 13 -Color '#BEC1C6' -Weight 'SemiBold' -Bottom 2)) }
    } else {
        [void]$panel.Children.Add((New-TextBlock -Text ('Space freed now: ' + (Format-Bytes $Summary.FreedBytes)) -Size 22 -Color '#ECEDEF' -Weight 'Bold' -Bottom 2))
        if ($Summary.DeferredBytes -gt 0) {
            $qDirShow = if ($Summary.QuarantineDir) { $Summary.QuarantineDir } else { $Summary.QuarantinePlannedDir }
            [void]$panel.Children.Add((New-TextBlock -Text ('Moved to quarantine (still uses space on C: until you delete the quarantine): ' + (Format-Bytes $Summary.DeferredBytes)) -Size 13 -Color '#BEC1C6' -Weight 'SemiBold' -Bottom 2))
            [void]$panel.Children.Add((New-TextBlock -Text ('Quarantine: ' + $qDirShow) -Size 11.5 -Color '#B5B8BE' -Bottom 2))
            [void]$panel.Children.Add((New-TextBlock -Text 'To restore, move the files back using the Original/Quarantine paths from manifest.json. Nothing in quarantine was permanently deleted.' -Size 11.5 -Color '#7F848B' -Bottom 2))
        }
    }
    $countsLine = 'Items succeeded: {0} · failed/skipped: {1} · files removed: {2} · folders removed: {3} · skipped during actions: {4}' -f $Summary.Succeeded, $Summary.Failed, $Summary.RemovedFiles, $Summary.RemovedDirs, $Summary.SkippedCount
    [void]$panel.Children.Add((New-TextBlock -Text $countsLine -Size 12 -Color '#B5B8BE' -Top 6 -Bottom 3))
    if ($Summary.RestorePoint -and $Summary.RestorePoint.Requested) {
        $rpMsg = if ($Summary.RestorePoint.Success) { 'Restore point: created. It does NOT recover personal files, caches or quarantined items.' } else { 'Restore point: ' + $Summary.RestorePoint.Message + ' (cleanup continued).' }
        [void]$panel.Children.Add((New-TextBlock -Text $rpMsg -Size 12 -Color '#BEC1C6' -Bottom 3))
    }
    if ($Summary.ManifestPath) { [void]$panel.Children.Add((New-TextBlock -Text ('Quarantine manifest: ' + $Summary.ManifestPath) -Size 11.5 -Color '#B5B8BE' -Bottom 3)) }
    [void]$panel.Children.Add((New-TextBlock -Text ('Full log: ' + $Summary.LogFile) -Size 11.5 -Color '#7F848B' -Bottom 8))

    [void]$panel.Children.Add((New-TextBlock -Text 'Details by item' -Size 13 -Color '#ECEDEF' -Weight 'SemiBold' -Top 4 -Bottom 4))
    $shown = 0
    foreach ($r in @($Summary.Results)) {
        if ($shown -ge 100) { [void]$panel.Children.Add((New-TextBlock -Text '... remaining items omitted in this window; check the log.' -Size 11.5 -Color '#7F848B')); break }
        $tag = if ($r.DryRun) { 'SIMULATION' } elseif ($r.Success) { 'OK' } else { 'FAILED/SKIPPED' }
        $color = if ($r.DryRun) { '#BEC1C6' } elseif ($r.Success) { '#CFD1D5' } else { '#E2E3E6' }
        $extra = ''
        if ($r.FreedBytes -gt 0) { $extra += ' · freed: ' + (Format-Bytes $r.FreedBytes) }
        if ($r.DeferredBytes -gt 0) { $extra += ' · quarantine: ' + (Format-Bytes $r.DeferredBytes) }
        [void]$panel.Children.Add((New-TextBlock -Text ('[{0}] {1}{2}' -f $tag, $r.Name, $extra) -Size 12 -Color $color -Weight 'SemiBold' -Top 3 -Bottom 0))
        [void]$panel.Children.Add((New-TextBlock -Text ([string]$r.Message) -Size 11.5 -Color '#B5B8BE' -Bottom 2))
        $shown++
    }
    $scroll.Content = $panel
    [void]$root.Children.Add($btnPanel); [void]$root.Children.Add($scroll); $dlg.Content = $root
    [void]$dlg.ShowDialog()
}

function Show-SimpleMessage {
    param([string]$Title, [string]$Message, [string]$Icon = 'Information')
    [void][Windows.MessageBox]::Show($script:Window, $Message, $Title, 'OK', $Icon)
}

function Start-WorkerJob {
    param([string]$Kind, [hashtable]$Payload, [hashtable]$State)
    if (-not $State) { throw 'Job state not provided.' }
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine('param($State, $Payload)')
    [void]$sb.AppendLine("`$script:GimmeVersion = '$($script:GimmeVersion)'")
    foreach ($name in $script:WorkerFunctionNames) {
        $cmd = Get-Command -Name $name -CommandType Function -ErrorAction Stop
        [void]$sb.AppendLine("function $name {")
        [void]$sb.AppendLine($cmd.Definition)
        [void]$sb.AppendLine('}')
    }
    [void]$sb.AppendLine(@'
$ErrorActionPreference = 'Stop'
try {
    if ($Payload.Kind -eq 'Scan') { Invoke-ScanJob -State $State -Payload $Payload }
    elseif ($Payload.Kind -eq 'Cleanup') { Invoke-CleanupJob -State $State -Payload $Payload }
    else { throw "Unknown job kind: $($Payload.Kind)" }
} catch [System.OperationCanceledException] {
    $State.Cancelled = $true
    $State.Status = 'Cancelled.'
    if ($Payload.Kind -eq 'Scan') { $State.ResultItems = @() }
} catch {
    $State.Error = $_.Exception.Message
    $State.Status = 'Error: ' + $_.Exception.Message
} finally {
    $State.Done = $true
    $State.Progress = 100
}
'@)
    $ps = [powershell]::Create()
    [void]$ps.AddScript($sb.ToString())
    [void]$ps.AddArgument($State)
    [void]$ps.AddArgument($Payload)
    try { $async = $ps.BeginInvoke() } catch { $ps.Dispose(); throw }
    $script:CurrentJob = @{ PowerShell = $ps; Async = $async; State = $State; Kind = $Kind }
}

function Invoke-PollJob {
    if (-not $script:CurrentJob) { return }
    $job = $script:CurrentJob; $st = $job.State
    try {
        $p = [double]$st.Progress
        if ($p -lt 0) { $p = 0 }; if ($p -gt 100) { $p = 100 }
        $script:Progress.Value = $p
        if ($st.Status) { $script:StatusText.Text = [string]$st.Status }
    } catch { }
    if (-not $st.Done) { return }
    $script:PollTimer.Stop()
    try { [void]$job.PowerShell.EndInvoke($job.Async) } catch { if (-not $st.Error) { $st.Error = $_.Exception.Message } }
    finally { try { $job.PowerShell.Dispose() } catch { } }
    $script:CurrentJob = $null
    if ($job.Kind -eq 'Scan') { Complete-ScanJob -State $st } else { Complete-CleanupJob -State $st }
}

function Complete-ScanJob {
    param($State)
    $script:Progress.Value = 100
    if ($State.Error) {
        Write-GLog $script:LogFile ("Scan failed: {0}" -f $State.Error) 'ERROR'
        $script:AllItems = @(); $script:HasScanned = $false; $script:CurrentCategoryKey = 'ALL'
        Update-CategoryList; Update-CategoryHeader; Update-DataGridView
        $script:StatusText.Text = 'Scan failed. See the log: ' + $script:LogFile
        Set-UiBusy $false
        Show-SimpleMessage -Title 'Scan error' -Message ("Could not complete the scan:`n`n{0}`n`nLog: {1}" -f $State.Error, $script:LogFile) -Icon 'Error'
        return
    }
    if ($State.Cancelled) {
        $script:AllItems = @(); $script:HasScanned = $false; $script:CurrentCategoryKey = 'ALL'
        Update-CategoryList; Update-CategoryHeader; Update-DataGridView
        $script:StatusText.Text = 'Scan cancelled by the user. Nothing was changed.'
        Write-GLog $script:LogFile 'Scan cancelled by the user.' 'WARN'
        Set-UiBusy $false
        return
    }
    $script:AllItems = @($State.ResultItems)
    foreach ($it in $script:AllItems) {
        if (-not $it.CanSelect) { $it.Selected = $false }
        if ($it.Selected -and ($it.Risk -ne 'Low' -or $it.CanDelete -ne 'Yes')) { $it.Selected = $false }
    }
    $script:HasScanned = $true; $script:CurrentCategoryKey = 'ALL'
    Update-CategoryList
    $sel = $script:CategoriesList.SelectedItem
    if ($sel) { $script:CurrentCategoryKey = [string]$sel.Key }
    Update-CategoryHeader; Update-DataGridView
    $presel = @($script:AllItems | Where-Object { $_.Selected })
    $preselBytes = [int64]0; foreach ($p in $presel) { $preselBytes += [int64]$p.Bytes }
    $script:StatusText.Text = 'Scan complete: {0} item(s); {1} low-risk pre-selected ({2}). Review before continuing.' -f $script:AllItems.Count, $presel.Count, (Format-Bytes $preselBytes)
    Set-UiBusy $false
}

function Complete-CleanupJob {
    param($State)
    $summary = $State.Result
    if (-not $summary) {
        $msg = if ($State.Error) { $State.Error } else { 'Cleanup did not return a result.' }
        Write-GLog $script:LogFile ("Cleanup failed: {0}" -f $msg) 'ERROR'
        Set-UiBusy $false
        $script:StatusText.Text = 'Cleanup failed. See the log: ' + $script:LogFile
        Show-SimpleMessage -Title 'Cleanup error' -Message ("Could not complete the cleanup:`n`n{0}`n`nLog: {1}" -f $msg, $script:LogFile) -Icon 'Error'
        return
    }
    foreach ($it in $script:AllItems) { $it.Selected = $false }
    Show-ResultDialog -Summary $summary
    Update-DiskInfo
    Update-DataGridView
    Set-UiBusy $false
    if ($summary.Cancelled) {
        $script:StatusText.Text = 'Cleanup cancelled. What was already completed was written to the log; the rest was not executed.'
    } elseif ($summary.DryRun) {
        $script:StatusText.Text = 'Simulation complete: nothing was deleted or moved. Log: ' + $script:LogFile
    } else {
        $script:StatusText.Text = 'Cleanup complete. Freed now: {0}; quarantined: {1}; skipped: {2}. Log: {3}' -f (Format-Bytes $summary.FreedBytes), (Format-Bytes $summary.DeferredBytes), $summary.SkippedCount, $script:LogFile
    }
}

function Start-ScanFromUi {
    if ($script:IsBusy) { return }
    $script:LogFile = Get-NewSessionLogFile
    Write-GLog $script:LogFile ("SESSION STARTED. Gimme My C: Space Back {0}. User: {1}\{2}. Admin: yes." -f $script:GimmeVersion, $env:USERDOMAIN, $env:USERNAME) 'INFO'
    $script:AllItems = @(); $script:HasScanned = $false; $script:CurrentCategoryKey = 'ALL'
    $script:CategoryItems.Clear(); $script:ViewItems.Clear(); $script:DetailTitle.Text = 'Item details'; $script:DetailPath.Text = 'Scanning...'; $script:DetailWhat.Text = ''; $script:DetailMeta.Text = ''; $script:DetailConsequence.Text = ''; $script:DetailReason.Text = ''
    $script:Progress.Value = 0; $script:StatusText.Text = 'Starting read-only scan...'
    Update-CategoryHeader
    Set-UiBusy $true
    $state = [hashtable]::Synchronized(@{ Kind = 'Scan'; Progress = 0.0; Status = 'Starting scan...'; Done = $false; CancelRequested = $false; Cancelled = $false; Error = ''; ResultItems = @(); Result = $null })
    $payload = @{ Kind = 'Scan'; LogFile = $script:LogFile }
    try {
        Start-WorkerJob -Kind 'Scan' -Payload $payload -State $state
        $script:PollTimer.Start()
    } catch {
        $script:CurrentJob = $null; Set-UiBusy $false
        Write-GLog $script:LogFile ("Failed to start background job: {0}" -f $_.Exception.Message) 'ERROR'
        Show-SimpleMessage -Title 'Error' -Message ("Could not start the scan: {0}" -f $_.Exception.Message) -Icon 'Error'
    }
}

function Request-CancelJob {
    if (-not $script:CurrentJob) { return }
    $script:CurrentJob.State.CancelRequested = $true
    $script:CancelButton.IsEnabled = $false
    $script:StatusText.Text = 'Cancelling... waiting for the current step to finish.'
    Write-GLog $script:LogFile 'Cancellation requested by the user.' 'WARN'
}

function Start-CleanupFromUi {
    if ($script:IsBusy) { return }
    $selected = @($script:AllItems | Where-Object { $_.Selected -and $_.CanSelect -and $_.Action -ne 'None' })
    if ($selected.Count -eq 0) { Show-SimpleMessage -Title 'Nothing selected' -Message 'Select at least one allowed item before continuing.' -Icon 'Warning'; return }
    $dry = ($script:DryRunCheck.IsChecked -eq $true)
    $rp = ($script:RestorePointCheck.IsChecked -eq $true)
    $confirmed = Show-ConfirmDialog -SelectedItems $selected -DryRun $dry -CreateRestorePoint $rp
    if (-not $confirmed) {
        Write-GLog $script:LogFile 'Cleanup NOT confirmed by the user (cancelled in the confirmation box).' 'INFO'
        return
    }
    $totalBytes = [int64]0; foreach ($s in $selected) { $totalBytes += [int64]$s.Bytes }
    Write-GLog $script:LogFile ("FINAL CONFIRMATION RECEIVED. dryRun={0}; createRestorePoint={1}; items={2}; estimatedTotal={3}. Items: {4}" -f $dry, ($rp -and -not $dry), $selected.Count, (Format-Bytes $totalBytes), (($selected | ForEach-Object { $_.Name }) -join ' | ')) 'ACTION'
    $script:Progress.Value = 0; $script:StatusText.Text = if ($dry) { 'Running simulation (nothing will be changed)...' } else { 'Starting cleanup...' }
    Set-UiBusy $true
    $state = [hashtable]::Synchronized(@{ Kind = 'Cleanup'; Progress = 0.0; Status = 'Starting cleanup...'; Done = $false; CancelRequested = $false; Cancelled = $false; Error = ''; Result = $null })
    $payload = @{ Kind = 'Cleanup'; Items = $selected; DryRun = $dry; CreateRestorePoint = ($rp -and -not $dry); LogFile = $script:LogFile }
    try {
        Start-WorkerJob -Kind 'Cleanup' -Payload $payload -State $state
        $script:PollTimer.Start()
    } catch {
        $script:CurrentJob = $null; Set-UiBusy $false
        Write-GLog $script:LogFile ("Failed to start background cleanup: {0}" -f $_.Exception.Message) 'ERROR'
        Show-SimpleMessage -Title 'Error' -Message ("Could not start the cleanup: {0}" -f $_.Exception.Message) -Icon 'Error'
    }
}

function Start-GimmeMyCSpaceBack {
    param([int]$AutoCloseMs = 0, [switch]$SkipAdminCheck) # AutoCloseMs/SkipAdminCheck: used only in UI tests; the public command passes no parameters.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and -not $SkipAdminCheck) {
        $adminMsg = "Gimme My C: Space Back must be run as Administrator.`n`nClose this window, open PowerShell as Administrator and run again:`n`nirm https://raw.githubusercontent.com/GuhDyt/gimme-my-c-space-back/main/gimme.ps1 | iex"
        try { Write-Host ''; Write-Host 'Gimme My C: Space Back: permission required.' -ForegroundColor Yellow; Write-Host $adminMsg -ForegroundColor Yellow; Write-Host '' } catch { }
        try {
            Add-Type -AssemblyName PresentationFramework
            [void][Windows.MessageBox]::Show($adminMsg, 'Permission required — Gimme My C: Space Back', 'OK', 'Warning')
        } catch { }
        return
    }
    Add-Type -AssemblyName PresentationFramework
    Add-Type -AssemblyName PresentationCore
    Add-Type -AssemblyName WindowsBase
    Add-Type -AssemblyName System.Xaml

    $script:AllItems = @()
    $script:HasScanned = $false
    $script:IsBusy = $false
    $script:CurrentJob = $null
    $script:CurrentCategoryKey = 'ALL'
    $script:LogFile = ''
    $script:ViewItems = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
    $script:CategoryItems = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'

    $script:Window = [Windows.Markup.XamlReader]::Parse($script:UiXaml)
    # Keep the default size inside the working area on smaller displays.
    $wa = [Windows.SystemParameters]::WorkArea
    if ($script:Window.Width -gt $wa.Width) { $script:Window.Width = $wa.Width }
    if ($script:Window.Height -gt $wa.Height) { $script:Window.Height = $wa.Height }
    $names = @('DiskText','CategoriesList','ScanButton','CancelButton','DryRunCheck','RestorePointCheck','CategoryTitle','CategoryDesc','ItemsGrid','DetailTitle','DetailPath','DetailWhat','DetailMeta','DetailConsequence','DetailReason','SelectedSummary','SelectedTotalText','SelectRecommendedButton','ClearSelectionButton','CleanButton','StatusText','Progress')
    foreach ($n in $names) { Set-Variable -Name $n -Value ($script:Window.FindName($n)) -Scope Script }
    $script:ItemsGrid.ColumnHeaderStyle = $script:Window.FindResource('DarkHeader')
    $script:ItemsGrid.RowStyle = $script:Window.FindResource('DarkRow')
    $script:ItemsGrid.CellStyle = $script:Window.FindResource('DarkCell')
    $script:CategoriesList.ItemsSource = $script:CategoryItems
    $script:ItemsGrid.ItemsSource = $script:ViewItems

    $script:ScanButton.Add_Click({ Start-ScanFromUi })
    $script:CancelButton.Add_Click({ Request-CancelJob })
    $script:CleanButton.Add_Click({ Start-CleanupFromUi })
    $script:DryRunCheck.Add_Click({ Update-Totals })
    $script:SelectRecommendedButton.Add_Click({
        foreach ($it in $script:AllItems) { $it.Selected = [bool]($it.Preselect -and $it.CanSelect -and $it.Risk -eq 'Low' -and $it.CanDelete -eq 'Yes') }
        Update-DataGridView
    })
    $script:ClearSelectionButton.Add_Click({
        foreach ($it in $script:AllItems) { $it.Selected = $false }
        Update-DataGridView
    })
    $script:CategoriesList.Add_SelectionChanged({
        $sel = $script:CategoriesList.SelectedItem
        if ($sel) {
            $script:CurrentCategoryKey = [string]$sel.Key
            Update-CategoryHeader
            Update-DataGridView
        }
    })
    $script:ItemsGrid.Add_SelectionChanged({ Update-DetailPanel })
    $script:ItemsGrid.Add_SizeChanged({ Update-GridNameColumn })
    $script:ItemsGrid.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler]{
        param($sender, $e)
        $cb = $e.Source -as [Windows.Controls.CheckBox]
        if (-not $cb) { $cb = $e.OriginalSource -as [Windows.Controls.CheckBox] }
        if ($cb -and $cb.DataContext -and $cb.DataContext.PSObject.Properties['CanSelect']) {
            $item = $cb.DataContext
            if ($item.CanSelect) { $item.Selected = [bool]$cb.IsChecked } else { $cb.IsChecked = $false; $item.Selected = $false }
            Update-Totals
        }
    })

    $script:PollTimer = New-Object Windows.Threading.DispatcherTimer
    $script:PollTimer.Interval = [TimeSpan]::FromMilliseconds(150)
    $script:PollTimer.Add_Tick({ Invoke-PollJob })

    $script:Window.Add_Closing({
        if ($script:CurrentJob) {
            try { $script:CurrentJob.State.CancelRequested = $true } catch { }
        }
        if ($script:PollTimer) { $script:PollTimer.Stop() }
    })

    Update-DiskInfo
    Update-CategoryHeader
    Update-Totals
    Update-GridNameColumn
    if ($script:UiTestHook) {
        $script:HookTimer = New-Object Windows.Threading.DispatcherTimer
        $script:HookTimer.Interval = [TimeSpan]::FromMilliseconds(120)
        $script:HookTimer.Add_Tick({ $script:HookTimer.Stop(); if ($script:UiTestHook) { & $script:UiTestHook } })
        $script:HookTimer.Start()
    }
    if ($AutoCloseMs -gt 0) {
        $script:AutoCloseTimer = New-Object Windows.Threading.DispatcherTimer
        $script:AutoCloseTimer.Interval = [TimeSpan]::FromMilliseconds($AutoCloseMs)
        $script:AutoCloseTimer.Add_Tick({ $script:AutoCloseTimer.Stop(); $script:Window.Close() })
        $script:AutoCloseTimer.Start()
    }
    [void]$script:Window.ShowDialog()
    if ($script:PollTimer) { $script:PollTimer.Stop() }
    if ($script:AutoCloseTimer) { $script:AutoCloseTimer.Stop() }
}

if (-not $NoLaunch) { Start-GimmeMyCSpaceBack }

