param([string]$Bin, [string]$Work)
# Guided live check for the native window (Durum page, themes, dialogs, tray states).
# Run as administrator (tokenwatch needs it):
#   powershell -File tools\uitest.ps1 -Bin <dir with tokenwatch.exe + fake_reader.exe> -Work <scratch dir>
# Her calistirma <Work>\tw-uitest-<zaman> alt klasorunde calisir; bitince yalniz o klasor silinir,
# sonuc <Work>\tw-uitest-<zaman>.results.txt dosyasina kopyalanir. rules.ini calistirma sonunda eski haline doner.
# Fake %LOCALAPPDATA% / %APPDATA%: real credential files are never touched.
$ErrorActionPreference = 'Continue'
if (-not $Bin -or -not $Work) { Write-Host 'kullanim: -Bin <klasor> -Work <klasor>'; exit 1 }
# Never delete or reuse -Work itself: every run gets its own fresh subfolder, marked at creation.
$base = [IO.Path]::GetFullPath($Work).TrimEnd('\')
$protected = @($env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA, $env:ProgramData) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
if ($base -eq [IO.Path]::GetPathRoot($base).TrimEnd('\') -or $protected -contains $base) {
    Write-Host "-Work olarak surucu koku veya kullanici/sistem klasoru verilemez: $base" -ForegroundColor Red
    exit 1
}
$marker = '.tw-uitest-marker'
$twDir = "$env:ProgramData\TokenWatch"
$ini = "$twDir\rules.ini"
$jsonl = "$twDir\events.jsonl"
# The real rules.ini is kept on DISK (bak = its bytes, none = it did not exist), so it can be
# restored even if the console window is closed and no finally block runs.
$bak = "$twDir\rules.ini.uitest-bak"
$none = "$twDir\rules.ini.uitest-none"
function Restore-Ini {
    if (Test-Path -LiteralPath "$bak.tmp") { Remove-Item -LiteralPath "$bak.tmp" -Force } # never trusted
    if (Test-Path -LiteralPath $bak) {
        [IO.File]::WriteAllBytes($ini, [IO.File]::ReadAllBytes($bak))
        Remove-Item -LiteralPath $bak -Force
    } elseif (Test-Path -LiteralPath $none) {
        if (Test-Path -LiteralPath $ini) { Remove-Item -LiteralPath $ini -Force }
        Remove-Item -LiteralPath $none -Force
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
$Work = Join-Path $base ('tw-uitest-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $Work -ErrorAction Stop | Out-Null
Set-Content -LiteralPath (Join-Path $Work $marker) -Value 'tokenwatch uitest' -ErrorAction Stop
$res = "$Work\results.txt"
$p = $null
try {
Write-Host "Calisma klasoru: $Work" -ForegroundColor DarkGray

function Ask($id, $q) {
    Write-Host ""
    Write-Host "[$id] $q" -ForegroundColor Yellow
    $a = Read-Host "Oldu mu? (e/h, istersen yanina not yaz)"
    "$id`t$a" | Add-Content $res
}
function Note($s) { $s | Add-Content $res; Write-Host $s -ForegroundColor Cyan }
function Lines { if (Test-Path $jsonl) { @(Get-Content $jsonl).Count } else { 0 } }
function New-Junk($path) {
    New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
    [IO.File]::WriteAllBytes($path, [byte[]](1..64 | ForEach-Object { Get-Random -Max 256 }))
}

$fakeLocal = "$Work\fakelocal"
$fakeRoam = "$Work\fakeroam"
New-Item -ItemType Directory -Force $fakeRoam | Out-Null
$cookies = "$fakeLocal\Google\Chrome\User Data\Default\Network\Cookies"
New-Junk $cookies
$fr1 = "$Work\fake_reader.exe"
$fr2 = "$Work\ikinci_okuyucu.exe"
$fr3 = "$Work\ucuncu_okuyucu.exe"
# Own exes for the switch steps: an exe that alerted is silent for 60 s (DETECT_SUPPRESS_MS),
# so reusing $fr1 there made "chrome-on" read +0 whatever the switch did.
$fr4 = "$Work\kapali_okuyucu.exe"
$fr5 = "$Work\acik_okuyucu.exe"
Copy-Item "$Bin\fake_reader.exe" $fr1
Copy-Item "$Bin\fake_reader.exe" $fr2
Copy-Item "$Bin\fake_reader.exe" $fr3
Copy-Item "$Bin\fake_reader.exe" $fr4
Copy-Item "$Bin\fake_reader.exe" $fr5

# Hand-written allow in %VAR% form (tests the unallow %VAR% fix). UTF-16 with BOM.
[IO.File]::WriteAllText($ini, "[global]`r`nlang=tr`r`n[allow chrome]`r`nallow=%ProgramData%\TokenWatch\elle-izin.exe`r`n", [Text.Encoding]::Unicode)

# Starts tokenwatch with the fake profile dirs, set only around the child start.
function Start-TW([string[]]$extra) {
    $realLocal = $env:LOCALAPPDATA; $realRoam = $env:APPDATA
    $env:LOCALAPPDATA = $fakeLocal; $env:APPDATA = $fakeRoam
    try {
        if ($extra) { Start-Process "$Bin\tokenwatch.exe" -ArgumentList $extra -PassThru -WorkingDirectory $Bin }
        else { Start-Process "$Bin\tokenwatch.exe" -PassThru -WorkingDirectory $Bin }
    } finally { $env:LOCALAPPDATA = $realLocal; $env:APPDATA = $realRoam }
}
function Read-Alert($exe) {
    $before = Lines
    # A copy once vanished mid-run (cause unknown): record what is there, re-copy, keep going.
    if (-not (Test-Path -LiteralPath $exe)) {
        Note "EKSIK: $exe yok; klasorde: $((Get-ChildItem -LiteralPath $Work -Name) -join ', ')"
        Copy-Item -LiteralPath "$Bin\fake_reader.exe" -Destination $exe
    }
    try { Start-Process $exe -ArgumentList "--read `"$cookies`"" -NoNewWindow -Wait -ErrorAction Stop }
    catch { Note "HATA: $exe calistirilamadi: $($_.Exception.Message)"; return 0 }
    Start-Sleep 3
    (Lines) - $before
}

$p = Start-TW
Start-Sleep 4
Note "start: pid=$($p.Id) running=$(-not $p.HasExited) jsonl_lines=$(Lines)"

Write-Host "`n=== TokenWatch calisiyor (ayri konsol penceresinde). Adimlari sirayla yap. ===" -ForegroundColor Green

Ask "1-gizli" "Acilista hicbir TokenWatch penceresi gorunmedi mi? (sadece konsol ve tepsi simgesi olmali)"
Ask "2-durum" "Tepsi simgesine TIKLA. Pencere Durum sayfasinda mi acildi? Solda menu sirasi: Durum, Uyarilar, Guvenlik Gecmisi, Izin ve Filtreler, Hakkinda mi? Baslik 'Izleme acik' ile basliyor ve 'okunmamis uyari yok' diyor mu, alt satirda '<N> uygulama izleniyor' var mi?"
Ask "2b-tepsi-normal" "Tepsi simgesi NORMAL durumda mi (kirmizi uyari rozeti yok, sari ucgen yok)? Ipucu 0 uyari diyor mu?"
Ask "3-hakkinda" "Hakkinda sayfasi: ustte simge + 'TokenWatch' + 'Surum ...', altinda aciklama ve gizlilik metni (Turkce harfler bozuksuz), en altta 'Kaynak kod' ve 'Lisans: MIT' var mi? (Durum satirlari artik burada degil.)"
Ask "4-gecmis" "Guvenlik Gecmisi sayfasi: eski olaylar listede mi, Turkce harfler duzgun mu, 'Sadece YUKSEK' secince suzuyor mu, 'Son 7 gun' kutusu calisiyor mu?"
Ask "5-x" "Pencereyi sag ustteki X ile kapat. Pencere gizlendi mi? (Enter'a basinca surecin hala calistigini kontrol edecegim)"
Note "after X: running=$(-not $p.HasExited)"

Write-Host "`nSimdi bir uyari uretiyorum (fake_reader sahte Chrome cerezini okuyor)..." -ForegroundColor Green
Note "alert1: jsonl +$(Read-Alert $fr1)"
Ask "6a-tepsi-uyari" "Tepsi simgesi UYARI durumuna (kirmizi daire + unlem) gecti mi?"
Ask "6-balon" "Bildirim balonu geldi mi? Balona TIKLA: pencere Uyarilar sayfasinda mi acildi, satir KIRMIZI mi, menude 'Uyarilar' yaninda 1 rozeti var mi?"
Ask "6b-durum" "Durum sayfasina gec: 1 okunmamis uyari satiri ve baslikta '1 okunmamis uyari' var mi? Satirin 'Gor' dugmesi Uyarilar sayfasina goturuyor mu?"
Ask "7-ayrinti" "Uyarilar sayfasinda satiri sec. Ayrintida program yolu, PID, 'imzasiz', dosya yolu, telefon uyarisi, rehber adimlari ve 'Imzasiz program: pencereden izin verilemez...' satiri var mi? 'Bu programa izin ver...' dugmesi DEVRE DISI mi?"
Ask "8-konum" "'Dosya konumunu ac' dugmesine bas. Explorer'da fake_reader.exe secili mi acildi?"

Write-Host "`n--- Modal testi ---" -ForegroundColor Green
Write-Host "Guvenlik Gecmisi sayfasina gec ve bir satira CIFT TIKLA. Acilan 'Olay ayrintisi' kutusunu ACIK BIRAK."
Read-Host "Kutu aciksa Enter'a bas (iki yeni uyari uretecegim)"
$n = Read-Alert $fr2
Start-Sleep 2
$n += Read-Alert $fr3
Note "modal: jsonl +$n while box open (4 expected: 2 lines per read)"
Ask "9-modal-balon" "Kutu ACIKKEN yeni bildirim balonu geldi mi? Konsolda iki yeni uyari satiri var mi?"
Ask "9b-modal-tema" "Kutu temaya uygun mu (zemin, yazi, 'Tamam' dugmesi)? Metin secilip kopyalanabiliyor mu? Esc ve Enter kutuyu kapatiyor mu? (Kapattiysan tekrar cift tikla ve ACIK BIRAK.)"
Ask "10-modal-sonra" "Simdi kutuyu kapat. Hata/donma yok mu? Uyarilar sayfasinda 3 satir, menu rozeti 3 mu? Gecmis listesi yeni olaylari gosteriyor mu?"
Ask "11-okundu" "Uyarilar sayfasinda bir satir sec, 'Okundu'ya bas. Satir gitti mi, rozet 2 oldu mu, tepsi ipucu guncellendi mi?"
Ask "11b-normale-don" "Kalan uyarilari da 'Okundu' yap. Tepsi simgesi NORMALE dondu mu? Durum sayfasi 'okunmamis uyari yok' diyor mu?"

Write-Host "`n--- Izin ve Filtreler ---" -ForegroundColor Green
Ask "12-elle-izin" "Izin ve Filtreler sayfasi: 'Izin verdiginiz programlar' listesinde '%ProgramData%\TokenWatch\elle-izin.exe' / chrome satiri var mi?"
Ask "13-kaldir" "O satiri sec, 'Kaldir'a bas (dugmenin SAG kenarina da tikla). Satir gitti mi, hata kutusu cikmadi mi?"
Note "rules.ini after Kaldir:`r`n$(Get-Content $ini -Raw -Encoding Unicode)"
Ask "14-kurulu-degil" "'Korunan uygulamalar' listesi: Chrome acik mi? Kurulu olmayanlar (Edge, Firefox vb.) GRI ve 'kurulu degil' mi, anahtarlari degismiyor mu?"
Write-Host "Chrome anahtarini KAPAT (fareyle)."
Read-Host "Kapattiysan Enter (Chrome okumasini deneyecegim, uyari GELMEMELI)"
Note "rules.ini after Chrome off:`r`n$(Get-Content $ini -Raw -Encoding Unicode)"
Note "chrome-off: jsonl +$(Read-Alert $fr4) (0 expected)"
Write-Host "Chrome anahtarini TEKRAR ac."
Read-Host "Actiysan Enter (bu sefer uyari GELMELI)"
Note "chrome-on: jsonl +$(Read-Alert $fr5) (2 expected)"
Ask "15-chrome" "Anahtar kapaliyken uyari gelmedi, acinca geldi mi?"
Ask "16-hamdisk" "'Ham disk erisimini kaydet' satirini ac, sonra kapat. Hata kutusu cikmadi mi?"

Write-Host "`n--- Yalniz klavye ---" -ForegroundColor Green
Write-Host "Fareyi BIRAK. Sadece Tab, Shift+Tab, Ctrl+Tab, Space, Enter, Esc, ok tuslari."
Ask "17-klavye-sayfalar" "Ctrl+Tab ile tum sayfalari gez (Durum, Uyarilar, Gecmis, Izin ve Filtreler, Hakkinda, tekrar Durum). Her sayfada Tab ile tum denetimlere ulasilip odak halkasi gorunuyor mu? Ctrl+Shift+Tab geri gidiyor mu?"
Ask "18-klavye-anahtar" "Izin ve Filtreler: Tab ile 'Korunan uygulamalar' listesine gel, ok tuslariyla bir satira in, SPACE'e bas: anahtar degisti mi (ilk Space dahil)? Tekrar SPACE ile geri al. Ham disk satirinda da SPACE calisiyor mu?"
Ask "19-klavye-diger" "Uyarilar/Gecmis sayfalarinda listeler ok tuslariyla geziliyor, Enter dugmelere basiyor mu? Esc pencereyi gizliyor mu? (Tepsiden tekrar ac.)"
Ask "19b-izin-iptal" "Imzali bir programin uyarisinda 'Bu programa izin ver...' ile onay kutusunu ac (yoksa 'h' yaz, nedenini ekle). Tab ile 'Izin ver' dugmesine git, Shift+Tab ile yol kutusuna don, Enter'a bas: kutu IPTAL olarak kapandi mi, izin yazilmadi mi (Izin ve Filtreler listesinde yeni satir yok)?"

Write-Host "`n--- Windows temasi ---" -ForegroundColor Green
Write-Host "Ayarlar > Kisisellestirme > Renkler: Modu ACIK/KOYU degistir. Once pencere ACIKKEN. (Ilk modu aklinda tut.)"
Ask "20-tema-acik" "Pencere ACIKKEN uygulama temasini degistirdin: pencere (zemin, kartlar, menu, baslik cubugu, Durum, Uyarilar, Gecmis, Izin, Hakkinda) aninda yeni temaya gecti mi, okunmaz yazi/renk kalmadi mi? Sonra modu ESKI degerine geri al."
Write-Host "Pencereyi X ile GIZLE, temayi tekrar degistir, sonra tepsiden pencereyi ac."
Ask "21-tema-gizli" "Pencere GIZLIYKEN yapilan tema degisimi, pencere acilinca dogru uygulanmis mi? Tepsi simgesi gorev cubugu temasina uygun mu?"
Write-Host "Yuksek karsitlik: Alt+Sol Shift+PrintScreen (ya da Ayarlar > Erisilebilirlik > Karsitlik temalari)."
Ask "22-yuksek-karsitlik" "Yuksek karsitligi ACTIN: tum yazilar/dugmeler/listeler sistem renklerinde ve okunur mu (ozel koyu tema ve Mica yok)? KAPATINCA normale donuyor mu?"

Write-Host "`n--- Olcek ---" -ForegroundColor Green
Write-Host "Ayarlar > Sistem > Ekran > Olcek: %125 yap. (Eski degerini aklinda tut.)"
Ask "23-dpi-125" "%125'te pencere: yazi kesik veya ust uste degil mi, dugmeler ve satirlar orantili mi, pencereyi en kucuk boyuta cektiginde de duzgun mu?"
Write-Host "Simdi %150 yap."
Ask "24-dpi-150" "%150'de ayni kontrol (Durum, Uyarilar, Izin ve Filtreler sayfalari). Sonra olcegi ESKI degerine geri al."

Write-Host "`n--- Cikis (1. calistirma) ---" -ForegroundColor Green
Write-Host "Tepsi simgesine SAG TIKLA, 'Cikis'i sec."
Read-Host "Sectiysen Enter"
$exited = $p.WaitForExit(15000)
Start-Sleep 2
$sess = (logman query -ets | Select-String TokenWatchSession) -ne $null
Note "exit1: exited=$exited code=$(if ($exited) { $p.ExitCode }) session_left=$sess"
Ask "25-cikis" "Konsol penceresi kapandi ve tepsi simgesi gitti mi?"
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force; Note "forced stop" }

Write-Host "`n--- Kisitli mod: --no-audit ---" -ForegroundColor Green
$p = Start-TW @('--no-audit')
Start-Sleep 4
Note "no-audit start: pid=$($p.Id) running=$(-not $p.HasExited)"
Ask "26-kisitli-simge" "Tepsi simgesi KISITLI rozetinde mi (sari ucgen + koyu unlem)? (Ipucu yalniz 'TokenWatch izliyor' der, kisitli yazmaz; kisitli bilgisi Durum kartindadir, bir sonraki adimda bakilacak.)"
Ask "27-kisitli-durum" "Tepsiden pencereyi ac: Durum basligi 'Izleme kisitli' ile basliyor mu? Izleme kartinda 'Surec erisimi izleme' Kapali ve 'Surec erisimi izleme acilamadi: baska programlarin tarayici bellegine erisimi gorulmez.' notu var mi? Koruma/kalkan iddiasi YOK mu?"
Note "no-audit alert: jsonl +$(Read-Alert $fr1)"
Ask "28-kisitli-uyari" "Bir uyari uretildi (dosya erisimi hala izleniyor). Uyari simgesi kisitli simgesinin ustune gecti mi; 'Okundu' sonrasi kisitliya DONDU mu (normale degil)?"
Write-Host "Tepsi simgesine SAG TIKLA, 'Cikis'i sec."
Read-Host "Sectiysen Enter"
$exited = $p.WaitForExit(15000)
Start-Sleep 2
Note "exit2: exited=$exited code=$(if ($exited) { $p.ExitCode })"
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force; Note "forced stop" }

Write-Host "`nBitti, tesekkurler. Sonuclar: $res" -ForegroundColor Green
Read-Host "Enter"
} finally {
    # Runs on normal end, Ctrl+C, exception and early exit.
    if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; $p.WaitForExit(5000) | Out-Null }
    try { Restore-Ini; Write-Host 'rules.ini eski haline getirildi.' -ForegroundColor DarkGray }
    catch { Write-Host "UYARI: rules.ini geri yuklenemedi, yedek duruyor: $bak ($_)" -ForegroundColor Red }
    # Delete only the folder this run created, and only if its marker is still there.
    if ((Split-Path -Leaf $Work) -like 'tw-uitest-*' -and (Test-Path -LiteralPath (Join-Path $Work $marker))) {
        Copy-Item -LiteralPath $res -Destination "$base\$(Split-Path -Leaf $Work).results.txt" -ErrorAction SilentlyContinue
        # An elevated recursive delete could follow a planted junction/symlink: leave such a folder alone.
        if (Get-ChildItem -LiteralPath $Work -Recurse -Force -Attributes ReparsePoint -ErrorAction SilentlyContinue) {
            Write-Host "UYARI: $Work icinde baglanti noktasi (junction/symlink) var, klasor silinmedi." -ForegroundColor Red
        } else { Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue }
        Write-Host "Sonuclar: $base\$(Split-Path -Leaf $Work).results.txt" -ForegroundColor DarkGray
    }
}
