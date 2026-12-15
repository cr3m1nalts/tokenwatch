# Fails if tokenwatch.exe statically imports a network DLL, or src/ names a network API.
# TokenWatch never talks to the network; this keeps it that way.
# cryptnet.dll is not banned: WinVerifyTrust loads it on its own (revocation), not tokenwatch.
param([Parameter(Mandatory = $true)][string]$Exe)
$ErrorActionPreference = 'Stop'

$banned = 'winhttp', 'wininet', 'ws2_32', 'wsock32', 'mswsock', 'urlmon', 'dnsapi', 'iphlpapi',
          'winsock', 'websocket', 'httpapi', 'webio'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$dumpbin = Get-ChildItem (Join-Path $vs 'VC\Tools\MSVC') -Recurse -Filter dumpbin.exe |
    Where-Object { $_.FullName -match 'Hostx64\\x64' } | Select-Object -First 1
if (-not $dumpbin) { throw 'dumpbin.exe not found' }

$out = & $dumpbin.FullName /nologo /dependents $Exe
if ($LASTEXITCODE -ne 0) { throw "dumpbin failed on $Exe" }
# Static and delay-load imports are the indented *.dll lines.
$dlls = $out | Where-Object { $_ -match '^\s+\S+\.dll\s*$' } | ForEach-Object { $_.Trim() }
if (-not $dlls) { throw 'no imports parsed: dumpbin output changed?' }
Write-Host "Imports of ${Exe}:"; $dlls | ForEach-Object { Write-Host "  $_" }

$fail = $false
foreach ($d in $dlls) {
    $base = [IO.Path]::GetFileNameWithoutExtension($d).ToLowerInvariant()
    if ($banned -contains $base) { Write-Host "::error::network DLL imported: $d"; $fail = $true }
}

$src = Join-Path $PSScriptRoot '..\src'
$api = 'winhttp|wininet|ws2_32|wsock32|mswsock|urlmon|dnsapi|iphlpapi|winsock|WSAStartup|' +
       'InternetOpen|InternetConnect|HttpOpenRequest|HttpSendRequest|URLDownload|DnsQuery|' +
       'GetAdaptersInfo|GetAdaptersAddresses|getaddrinfo|gethostbyname|WebSocket'
$hits = Get-ChildItem $src -Recurse -File | Select-String -Pattern $api
foreach ($h in $hits) { Write-Host "::error file=$($h.Path),line=$($h.LineNumber)::network API in source: $($h.Line.Trim())"; $fail = $true }

if ($fail) { exit 1 }
Write-Host 'No network imports or network API names.'
