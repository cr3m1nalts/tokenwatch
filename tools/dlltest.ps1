param([string]$Bin, [string]$Work)
# Guided live check for M7.5 (DLL sideloading detection). Run as administrator:
#   powershell -File tools\dlltest.ps1 -Bin <dir with tokenwatch.exe, dll_loader.exe, tw_test_dll.dll> -Work <scratch dir>
# NOT: zaten calisan bir tokenwatch varsa once kapatin (tepsi > Cikis); betik kendi kopyasini baslatir.
# Her calistirma <Work>\tw-dlltest-<zaman> alt klasorunde calisir; bitince yalniz o klasor silinir,
# sonuc <Work>\tw-dlltest-<zaman>.results.txt dosyasina kopyalanir. rules.ini calistirma sonunda eski haline doner.
# Fake %LOCALAPPDATA% / %APPDATA%: real credential files are never touched.
# Satir sayimi: yalniz kural=dlltest ve eylem'inde "DLL" gecen satirlar sayilir (bir uyari = 1 satir).
$ErrorActionPreference = 'Continue'
if (-not $Bin -or -not $Work) { Write-Host 'kullanim: -Bin <klasor> -Work <klasor>'; exit 1 }
if (Get-Process tokenwatch -ErrorAction SilentlyContinue) {
    Write-Host 'Calisan bir tokenwatch var: once kapatin (tepsi > Cikis), sonra tekrar deneyin.' -ForegroundColor Red
    exit 1
}
# Never delete or reuse -Work itself: every run gets its own fresh subfolder, marked at creation.
$base = [IO.Path]::GetFullPath($Work).TrimEnd('\')
$protected = @($env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA, $env:ProgramData) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
if ($base -eq [IO.Path]::GetPathRoot($base).TrimEnd('\') -or $protected -contains $base) {
    Write-Host "-Work olarak surucu koku veya kullanici/sistem klasoru verilemez: $base" -ForegroundColor Red
    exit 1
}
$marker = '.tw-dlltest-marker'
$twDir = "$env:ProgramData\TokenWatch"
$ini = "$twDir\rules.ini"
$jsonl = "$twDir\events.jsonl"
# The real rules.ini is kept on DISK (bak = its bytes, none = it did not exist), so it can be
# restored even if the console window is closed and no finally block runs.
$bak = "$twDir\rules.ini.dlltest-bak"
$none = "$twDir\rules.ini.dlltest-none"
$own = "$twDir\rules.ini.dlltest-hash" # SHA-256 of the rules.ini this script wrote
function Restore-Ini {
    if (Test-Path -LiteralPath "$bak.tmp") { Remove-Item -LiteralPath "$bak.tmp" -Force } # never trusted
    if (Test-Path -LiteralPath $bak) {
        [IO.File]::WriteAllBytes($ini, [IO.File]::ReadAllBytes($bak))
        Remove-Item -LiteralPath $bak -Force
    } elseif (Test-Path -LiteralPath $none) {
        # Delete only the script's own unchanged file; anything else may be the user's: set it aside.
        if (Test-Path -LiteralPath $ini) {
            $mine = (Test-Path -LiteralPath $own) -and ((Get-Content -LiteralPath $own -Raw).Trim() -eq (Get-FileHash -LiteralPath $ini -Algorithm SHA256).Hash)
            if ($mine) { Remove-Item -LiteralPath $ini -Force }
            else { Rename-Item -LiteralPath $ini -NewName ('rules.ini.dlltest-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.bak') -ErrorAction Stop }
        }
        Remove-Item -LiteralPath $none -Force
        Remove-Item -LiteralPath $own -Force -ErrorAction SilentlyContinue
    }
}
try {
    if (-not (Test-Path -LiteralPath $twDir)) { New-Item -ItemType Directory -Path $twDir -ErrorAction Stop | Out-Null }
    Restore-Ini # left over from an interrupted earlier run
    if (Test-Path -LiteralPath $ini) {
        [IO.File]::WriteAllBytes("$bak.tmp", [IO.File]::ReadAllBytes($ini))
        Move-Item -LiteralPath "$bak.tmp" -Destination $bak -Force -ErrorAction Stop
    }
    else { Set-Content -LiteralPath $none -Value 'yok' -ErrorAction Stop }
} catch {
    Write-Host "rules.ini yedeklenemedi veya eski yedek geri yuklenemedi, test baslatilmadi: $_" -ForegroundColor Red
    exit 1
}
$Work = Join-Path $base ('tw-dlltest-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $Work -ErrorAction Stop | Out-Null
Set-Content -LiteralPath (Join-Path $Work $marker) -Value 'tokenwatch dlltest' -ErrorAction Stop
$res = "$Work\results.txt"
$p = $null
$loader = $null
try {
Write-Host "Calisma klasoru: $Work" -ForegroundColor DarkGray

function Note($s) { $s | Add-Content $res; Write-Host $s -ForegroundColor Cyan }
function Ask($id, $q) {
    Write-Host ""
    Write-Host "[$id] $q" -ForegroundColor Yellow
    $a = Read-Host "Oldu mu? (e/h, istersen yanina not yaz)"
    "$id`t$a" | Add-Content $res
}
# Encoding-agnostic: no Turkish letters in the patterns, so ANSI/UTF-8 reading cannot break them.
function Dll-Lines {
    if (-not (Test-Path $jsonl)) { return @() }
    @(Get-Content $jsonl -Encoding UTF8 | Where-Object { $_ -match '"kural":"dlltest"' -and $_ -match '"eylem":"[^"]*DLL[^"]*"' })
}
function Count { (Dll-Lines).Count }
function Last-Hash {
    $l = Dll-Lines | Select-Object -Last 1
    if ($l -match '"sha256":"([0-9a-fA-F]+)"') { $Matches[1] } else { '' }
}
# Every step loads a DLL with unique content (extra bytes): an earlier approval or cached
# verdict is keyed on content and must not hide the alert being tested.
function New-Variant($dest, [byte[]]$extra) {
    Copy-Item -LiteralPath "$Bin\tw_test_dll.dll" -Destination $dest -Force
    if ($extra) { $fs = [IO.File]::Open($dest, 'Append'); try { $fs.Write($extra, 0, $extra.Length) } finally { $fs.Close() } }
}
function Run-Loader($exe, $dllPath, [string[]]$more) {
    Start-Process $exe -ArgumentList (@("`"$dllPath`"") + $more) -NoNewWindow -Wait -ErrorAction Stop
}

$app = "$Work\app"; $data = "$Work\data"; $sub = "$app\sub"
New-Item -ItemType Directory -Force $app, $data, $sub | Out-Null
$fakeLocal = "$Work\fakelocal"; $fakeRoam = "$Work\fakeroam"
New-Item -ItemType Directory -Force $fakeLocal, $fakeRoam | Out-Null
Copy-Item "$Bin\dll_loader.exe" "$app\dll_loader.exe"
Copy-Item "$Bin\dll_loader.exe" "$sub\dll_loader.exe"
$dll = "$app\tw_test.dll"
New-Variant $dll $null

# UTF-16 with BOM. The exclude is there from the start so step 6 needs no second edit.
[IO.File]::WriteAllText($ini, "[global]`r`nlang=tr`r`n[rule dlltest]`r`nprefix=$data`r`nleaves=*`r`nallow=$app`r`n[allow dlltest]`r`nexclude=$sub`r`n", [Text.Encoding]::Unicode)
Set-Content -LiteralPath $own -Value (Get-FileHash -LiteralPath $ini -Algorithm SHA256).Hash

function Start-TW {
    $realLocal = $env:LOCALAPPDATA; $realRoam = $env:APPDATA
    $env:LOCALAPPDATA = $fakeLocal; $env:APPDATA = $fakeRoam
    try { Start-Process "$Bin\tokenwatch.exe" -PassThru -WorkingDirectory $Bin }
    finally { $env:LOCALAPPDATA = $realLocal; $env:APPDATA = $realRoam }
}
function Stop-TW {
    Read-Host "Tepsi simgesine SAG TIKLA, 'Cikis'i sec, sonra Enter"
    if ($p -and -not $p.WaitForExit(15000)) { Stop-Process -Id $p.Id -Force; Note "forced stop" }
}

$p = Start-TW
Start-Sleep 4
Note "start: pid=$($p.Id) running=$(-not $p.HasExited) dll_lines=$(Count)"
Write-Host "`n=== TokenWatch calisiyor (ayri konsol penceresinde). Adimlari sirayla yap. ===" -ForegroundColor Green

# 1
Read-Host "[1] dll_loader tw_test.dll yukleyecek: +1 YUKSEK 'supheli DLL yuklendi' uyarisi ve sha256 gelmeli. Enter"
$b = Count
Run-Loader "$app\dll_loader.exe" $dll @('--seconds', '1')
Start-Sleep 5
$h = Last-Hash
Note "1-yukle: dll_lines +$((Count) - $b) (1 expected) sha256=$h"
Ask "1-uyari" "Uyari penceresinde/konsolda YUKSEK 'supheli DLL yuklendi' var mi, ayrintida ayni sha256 gorunuyor mu?"

# 2
Read-Host "[2] Uyari penceresinden bu DLL'e IZIN VER (onay kutusunu onayla). Bitince Enter"
$iniText = if (Test-Path $ini) { Get-Content $ini -Raw -Encoding Unicode } else { '' }
$ok = $h -and ($iniText -match '(?im)^\[dll dlltest\]') -and ($iniText -match "(?i)sha256=$h")
Note "2-izin: rules.ini [dll dlltest] sha256=$h bulundu=$([bool]$ok)"
$b = Count
Run-Loader "$app\dll_loader.exe" $dll @('--seconds', '1')
Start-Sleep 5
Note "2-yeniden: dll_lines +$((Count) - $b) (0 expected)"
Ask "2-sessiz" "Izin verilen DLL ikinci yuklemede yeni uyari uretmedi mi?"

# 3
Write-Host "`n[3] Ayni adli DLL'in sonuna 1 bayt eklenecek (yeni ozet): +1 uyari beklenir."
Remove-Item -LiteralPath $dll -Force
New-Variant $dll ([byte[]]@(1))
Start-Sleep -Milliseconds 200 # past the USN slack: a DLL written within 16 ms of its load alerts "DLL dogrulanamadi"
$b = Count
Run-Loader "$app\dll_loader.exe" $dll @('--seconds', '1')
Start-Sleep 5
Note "3-yeni-ozet: dll_lines +$((Count) - $b) (1 expected) sha256=$(Last-Hash) (adim 1'dekinden farkli olmali)"
Ask "3-uyari" "Ayni adli ama degismis DLL icin yeniden YUKSEK uyari geldi mi?"

# 4
Write-Host "`n[4] --free-delete: DLL yuklenip hemen birakilacak ve silinecek. +1 uyari beklenir ('DLL dogrulanamadi' ya da 'supheli DLL yuklendi'; sessizlik gecmez)."
$del = "$app\silinecek.dll"
New-Variant $del ([byte[]]@(2, 2))
$b = Count
Run-Loader "$app\dll_loader.exe" $del @('--seconds', '1', '--free-delete')
Start-Sleep 5
Note "4-yukle-sil: dll_lines +$((Count) - $b) (1 expected)"
Ask "4-uyari" "Dosya silinmesine ragmen YUKSEK bir DLL uyarisi geldi mi? (hangisi: dogrulanamadi / supheli)"

# 5
Write-Host "`n[5] Acilis taramasi: once tokenwatch kapatilacak, dll_loader 120 sn calisacak, sonra tokenwatch baslatilacak. 30 sn icinde +1 uyari beklenir."
Stop-TW
$scan = "$app\tarama.dll"
New-Variant $scan ([byte[]]@(3, 3, 3))
$loader = Start-Process "$app\dll_loader.exe" -ArgumentList @("`"$scan`"", '--seconds', '120') -PassThru
Start-Sleep 2
$b = Count
$p = Start-TW
Start-Sleep 30
Note "5-acilis-taramasi: dll_lines +$((Count) - $b) (1 expected, 30 sn icinde)"
if (-not $loader.HasExited) { Stop-Process -Id $loader.Id -Force -ErrorAction SilentlyContinue }
Ask "5-uyari" "Tokenwatch, zaten yuklu olan DLL icin acilista uyari verdi mi?"

# 6
Write-Host "`n[6] Haric onek: $sub altindaki dll_loader.exe bir DLL yukleyecek; +0 uyari beklenir."
$sd = "$sub\tw_test.dll"
New-Variant $sd ([byte[]]@(4, 4, 4, 4))
$b = Count
Run-Loader "$sub\dll_loader.exe" $sd @('--seconds', '1')
Start-Sleep 5
Note "6-haric: dll_lines +$((Count) - $b) (0 expected)"
Ask "6-sessiz" "Haric tutulan klasorden yukleme uyari uretmedi mi?"

Stop-TW
Write-Host "`nBitti, tesekkurler. Sonuclar: $res" -ForegroundColor Green
Read-Host "Enter"
} finally {
    # Runs on normal end, Ctrl+C, exception and early exit.
    if ($loader -and -not $loader.HasExited) { Stop-Process -Id $loader.Id -Force -ErrorAction SilentlyContinue }
    if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; $p.WaitForExit(5000) | Out-Null }
    try { Restore-Ini; Write-Host 'rules.ini eski haline getirildi.' -ForegroundColor DarkGray }
    catch { Write-Host "UYARI: rules.ini geri yuklenemedi, yedek duruyor: $bak ($_)" -ForegroundColor Red }
    # Delete only the folder this run created, and only if its marker is still there.
    if ((Split-Path -Leaf $Work) -like 'tw-dlltest-*' -and (Test-Path -LiteralPath (Join-Path $Work $marker))) {
        Copy-Item -LiteralPath $res -Destination "$base\$(Split-Path -Leaf $Work).results.txt" -ErrorAction SilentlyContinue
        # An elevated recursive delete could follow a planted junction/symlink: leave such a folder alone.
        if (Get-ChildItem -LiteralPath $Work -Recurse -Force -Attributes ReparsePoint -ErrorAction SilentlyContinue) {
            Write-Host "UYARI: $Work icinde baglanti noktasi (junction/symlink) var, klasor silinmedi." -ForegroundColor Red
        } else { Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue }
        Write-Host "Sonuclar: $base\$(Split-Path -Leaf $Work).results.txt" -ForegroundColor DarkGray
    }
}
