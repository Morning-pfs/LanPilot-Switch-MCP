#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('agent','client')][string]$Role,
    [string]$InstallDir,
    [string]$LocalDist,
    [string]$Repository = '',
    [string]$ShortcutDir,
    [switch]$NoLaunch
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$tag = 'v1.0.0'
# The release builder binds each copy of this installer to its two archives.
$pins = @{ Agent = ''; Client = '' }

# The release builder embeds the same translated strings used by the source installer.
$translations = '{}'
$culture = [Globalization.CultureInfo]::CurrentUICulture.Name
if ($culture -match '^zh-(TW|HK|MO|Hant)') { $lang = 'zh_TW' }
elseif ($culture -match '^zh') { $lang = 'zh_CN' }
elseif ($culture -match '^ja') { $lang = 'ja_JP' }
else { $lang = 'en_US' }
if ($translations.Length -gt 2) {
    $messages = ($translations | ConvertFrom-Json).$lang
} else {
    $resource = Join-Path $PSScriptRoot "..\src\lanpilot_switch\locales\$lang.json"
    $messages = Get-Content -LiteralPath $resource -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Get-LanPilotSafePath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '[\x00-\x1f<>?"|*%]' -or
        $Path -match '^[\\/]' -or $Path -match '^[a-zA-Z]:[^\\/]' -or
        $Path -match '(^|[\\/])\.\.([\\/]|$)' -or $Path -match '[ ]([\\/]|$)') {
        throw $messages.installer_path
    }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $full = [IO.Path]::GetFullPath($full).TrimEnd('\')
    if ($full -notmatch '^[A-Za-z]:\\[^:]+$' -or $full -match '[. ](\\|$)' -or
        $full -match '(?i)\\(con|nul|aux|prn|com[0-9]|lpt[0-9])(\.|\\|$)' -or
        [IO.DriveInfo]::new($full.Substring(0,3)).DriveType -ne 'Fixed') {
        throw $messages.installer_drive
    }
    for ($part = [IO.DirectoryInfo]::new($full); $null -ne $part; $part = $part.Parent) {
        try {
            $attrs = [IO.File]::GetAttributes($part.FullName)
            if ($attrs -band [IO.FileAttributes]::ReparsePoint) { throw $messages.installer_linked }
        } catch [IO.FileNotFoundException] {
        } catch [IO.DirectoryNotFoundException] {}
    }
    return $full
}

function Receive-LanPilotAsset([string]$Name, [string]$Dest, [long]$Max) {
    if ($LocalDist) {
        $source = Get-LanPilotSafePath (Join-Path $LocalDist $Name)
        if ([IO.FileInfo]::new($source).Length -gt $Max) { throw $messages.installer_size }
        [IO.File]::Copy($source, $Dest, $false)
        return
    }
    Add-Type -AssemblyName System.Net.Http
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $client.MaxResponseContentBufferSize = $Max
    $client.Timeout = [TimeSpan]::FromSeconds(120)
    try {
        $uri = [Uri]"https://github.com/$Repository/releases/download/$tag/$Name"
        for ($count=0; $count -lt 5; $count++) {
            if ($uri.Scheme -ne 'https' -or $uri.Port -ne 443 -or $uri.UserInfo -or
                $uri.Host -notin 'github.com','release-assets.githubusercontent.com','objects.githubusercontent.com') {
                throw $messages.installer_redirect
            }
            $response = $client.GetAsync($uri).GetAwaiter().GetResult()
            try {
                if ([int]$response.StatusCode -in 301,302,303,307,308) {
                    $uri = [Uri]::new($uri, $response.Headers.Location)
                    continue
                }
                if ([int]$response.StatusCode -ne 200) { throw $messages.installer_download }
                [IO.File]::WriteAllBytes($Dest, $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult())
                return
            } finally { $response.Dispose() }
        }
        throw $messages.installer_hops
    } finally { $client.Dispose() }
}

function Expand-LanPilotArchive([string]$Zip, [string]$Folder, [string]$Expected) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $total = 0L
        $prefix = $Folder + '\'
        if ($archive.Entries.Count -gt 12000) { throw $messages.installer_entries }
        foreach ($entry in $archive.Entries) {
            $item = $entry.FullName
            $total += $entry.Length
            if ($item -match '(^/|\\|[:<>?"|*\x00-\x1f]|//|/$|[. ](/|$)|(^|/)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|/|$))' -or
                $item -notmatch '^(_internal/.+|LanPilot[-\w]*\.exe|LICENSE|QUICKSTART\.txt|THIRD-PARTY\.txt)$' -or
                ($entry.ExternalAttributes -band 1024) -or (($entry.ExternalAttributes -shr 16) -band 61440) -notin 0,32768 -or
                $total -gt 536870912 -or $entry.Length -gt 134217728 -or
                $entry.Length -gt (1048576 + 300 * $entry.CompressedLength) -or !$seen.Add($item)) {
                throw $messages.installer_invalid
            }
            $out = [IO.Path]::GetFullPath([IO.Path]::Combine($Folder,$item))
            if (!$out.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { throw $messages.installer_zip }
        }
        if (!$seen.Contains($Expected) -or !$seen.Contains('_internal/python312.dll') -or
            ($Expected -eq 'LanPilot-Setup.exe' -and !$seen.Contains('lanpilot-mcp.exe'))) {
            throw $messages.installer_missing
        }
        foreach ($entry in $archive.Entries) {
            $out = [IO.Path]::GetFullPath([IO.Path]::Combine($Folder,$entry.FullName))
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($out))
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$out,$false)
        }
    } finally { $archive.Dispose() }
}

if (!$Role) {
    Write-Host $messages.installer_agent
    Write-Host $messages.installer_client
    switch (Read-Host '1 / 2') {
        '1' { $Role='agent' }
        '2' { $Role='client' }
        default { throw $messages.installer_role }
    }
}
if ($Role -eq 'agent') { $kind='Agent'; $exe='LanPilot-Agent.exe' }
else { $kind='Client'; $exe='LanPilot-Setup.exe' }
if (!$LocalDist) {
    if (!$Repository) { $Repository = Read-Host $messages.installer_repo }
    if ($Repository -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}\z') { throw $messages.installer_bad_repo }
} else {
    $LocalDist = Get-LanPilotSafePath $LocalDist
}
if (!$InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA "LanPilot Switch\$kind" }
if (!$ShortcutDir) { $ShortcutDir = [Environment]::GetFolderPath('DesktopDirectory') }
$target = Get-LanPilotSafePath $InstallDir
$desktop = Get-LanPilotSafePath $ShortcutDir
$link = Get-LanPilotSafePath (Join-Path $desktop "LanPilot Switch - $kind.lnk")
if ((Test-Path -LiteralPath $target) -or (Test-Path -LiteralPath $link)) {
    throw $messages.installer_exists
}
if (![IO.Directory]::Exists($desktop)) { throw $messages.installer_shortcut }
$parent = [IO.Path]::GetDirectoryName($target)
[void][IO.Directory]::CreateDirectory($parent)
$stage = Join-Path $parent ('.lanpilot-' + [Guid]::NewGuid().ToString('N'))
$folder = Join-Path $stage 'payload'
$tempLink = Join-Path $desktop ('.lanpilot-' + [Guid]::NewGuid().ToString('N') + '.lnk')
if (Test-Path -LiteralPath $stage) { throw $messages.installer_stage }
$access = [Security.AccessControl.DirectorySecurity]::new()
$access.SetAccessRuleProtection($true,$false)
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
$access.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($user,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
if ($PSVersionTable.PSVersion.Major -lt 6) {
    [void][IO.Directory]::CreateDirectory($stage,$access)
} else {
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($stage),$access)
}
try {
    $filename = "LanPilot-Switch-$kind-Win64.zip"
    $zip = Join-Path $stage $filename
    $manifest = Join-Path $stage 'SHA256SUMS.txt'
    Receive-LanPilotAsset 'SHA256SUMS.txt' $manifest 2048
    $digests = @{}
    foreach ($row in [IO.File]::ReadAllLines($manifest,[Text.Encoding]::ASCII)) {
        if ($row -cnotmatch '\A([a-f0-9]{64})  (LanPilot-Switch-(?:Agent|Client)-Win64\.zip|install_lanpilot\.(?:ps1|cmd))\z' -or
            $digests.ContainsKey($Matches[2])) { throw $messages.installer_checksum }
        $digests[$Matches[2]] = $Matches[1]
    }
    if ($digests.Count -ne 4) { throw $messages.installer_incomplete }
    Receive-LanPilotAsset $filename $zip 134217728
    $sha = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($zip)
    try {
        $actual = ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
    if ($actual -cne $digests[$filename] -or ($pins[$kind] -and $actual -cne $pins[$kind])) {
        throw $messages.installer_verify
    }
    Expand-LanPilotArchive $zip $folder $exe
    $program = Join-Path $target $exe
    $icon = Join-Path $target '_internal\lanpilot_switch\assets\lanpilot.ico'
    $iconTarget = if (Test-Path -LiteralPath (Join-Path $folder '_internal\lanpilot_switch\assets\lanpilot.ico')) { $icon } else { $program }
    if (!('LanPilotShortcut' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;

[ComImport, Guid("00021401-0000-0000-C000-000000000046")]
class LanPilotShellLink {}

[ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("000214F9-0000-0000-C000-000000000046")]
interface ILanPilotShellLinkW {
    void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cch, IntPtr pfd, uint fFlags);
    void GetIDList(out IntPtr ppidl);
    void SetIDList(IntPtr pidl);
    void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cch);
    void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
    void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cch);
    void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
    void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cch);
    void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
    void GetHotkey(out short pwHotkey);
    void SetHotkey(short wHotkey);
    void GetShowCmd(out int piShowCmd);
    void SetShowCmd(int iShowCmd);
    void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cch, out int piIcon);
    void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
    void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
    void Resolve(IntPtr hwnd, uint fFlags);
    void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
}

public static class LanPilotShortcut {
    public static void Save(string lnk, string target, string dir, string icon, string desc) {
        var sl = (ILanPilotShellLinkW)new LanPilotShellLink();
        sl.SetPath(target);
        sl.SetWorkingDirectory(dir);
        sl.SetIconLocation(icon, 0);
        sl.SetDescription(desc);
        ((IPersistFile)sl).Save(lnk, true);
    }
}
"@
    }
    [LanPilotShortcut]::Save($tempLink, $program, $target, $iconTarget, "LanPilot Switch - $kind")
    if ((Get-LanPilotSafePath $target) -ne $target -or (Get-LanPilotSafePath $folder) -ne $folder -or
        [IO.Path]::GetDirectoryName($folder) -ne $stage -or [IO.Path]::GetDirectoryName($stage) -ne $parent) {
        throw $messages.installer_changed
    }
    [IO.Directory]::Move($folder,$target)
    try {
        [IO.File]::Move($tempLink,$link)
    } catch {
        if ((Get-LanPilotSafePath $target) -eq $target -and (Get-LanPilotSafePath $stage) -eq $stage -and
            [IO.Path]::GetDirectoryName($folder) -eq $stage) { [IO.Directory]::Move($target,$folder) }
        throw
    }
    Write-Host $messages.installer_success "LanPilot Switch $tag - $kind"
    if (!$NoLaunch) { Start-Process -FilePath $program -WorkingDirectory $target }
} finally {
    if ([IO.File]::Exists($tempLink)) { [IO.File]::Delete($tempLink) }
    if ((Get-LanPilotSafePath $stage) -eq $stage -and [IO.Path]::GetDirectoryName($stage) -eq $parent -and
        [IO.Path]::GetFileName($stage) -cmatch '^\.lanpilot-[a-f0-9]{32}$') {
        [IO.Directory]::Delete($stage,$true)
    }
}
