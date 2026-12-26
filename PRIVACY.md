# Gizlilik / Privacy

[Türkçe](#türkçe) | [English](#english)

## Türkçe

**Kısaca: TokenWatch hiçbir veriyi bilgisayarınızdan dışarı göndermez.**

### Ağ erişimi yok

- TokenWatch'ın kaynak kodunda ağ kodu yoktur: WinHTTP, WinINet, Winsock (soket) ya da URL indirme işlevi kullanılmaz. Sunucusu, hesabı, telemetrisi ve güncelleme denetimi yoktur.
- Program imzaları Windows'un `WinVerifyTrust` işleviyle denetlenir. Bu denetim yalnızca Windows'un önbelleğini kullanacak şekilde ayarlıdır (`WTD_CACHE_ONLY_URL_RETRIEVAL`). İptal listeleri için internetten bir şey indirilmez.
- Kendiniz doğrulayabilirsiniz: kaynak kodu okuyup derleyin, ya da güvenlik duvarında `tokenwatch.exe` için giden bağlantıları engelleyin. TokenWatch aynı şekilde çalışmaya devam eder.

### Ne okur

- Korunan dosyaların (çerezler, şifreler, oturum dosyaları) **içeriğini okumaz**. Yalnızca Windows'un bildirdiği "hangi program hangi dosyayı açtı" bilgisini işler.
- İmza denetimi için program ve DLL dosyalarını okur (imza ve SHA-256 özeti). Bu dosyalar kimlik bilgisi içermez.

### Bilgisayarınızda ne saklar

Hepsi `%ProgramData%\TokenWatch\` klasöründedir. Bu klasörü yalnızca yöneticiler ve SYSTEM okuyabilir.

| Dosya | İçerik |
|---|---|
| `events.jsonl` | Her uyarı için: zaman, önem, eylem, kural, dosya yolu, süreç kimliği, program yolu; varsa erişim hakları, DLL özeti ve nedeni. Eylem ve neden, uygulamanın o anki dilinde yazılır |
| `tokenwatch.log`, `tokenwatch.log.old` | Tanılama kaydı: başlatma ve hata mesajları, uyarıların kısa satırları (dosya ve program yolları dahil) |
| `rules.ini` | Verdiğiniz izinler ve ayarlar |
| `decoys.txt` | Kurulan tuzak dosyalarının yolları |

Dosya yollarında Windows kullanıcı adınız geçer (örneğin `C:\Users\<ad>\...`). Hata bildirirken kayıt paylaşacaksanız bunu bilerek paylaşın ya da adı silin.

### Kaldırma

1. Tuzakları kaldırın: **Durum** sayfasında "Kaldır" ya da yönetici terminalinde `.\tokenwatch.exe --remove-decoys`.
2. Windows açılınca başlatmayı kapatın: **Durum** sayfasında "Kapat" ya da yönetici terminalinde `.\tokenwatch.exe --autostart-off`.
3. TokenWatch'ı kapatın: tepsi menüsünde **Çıkış** ya da `.\tokenwatch.exe --stop`.
4. `%ProgramData%\TokenWatch\` klasörünü ve `tokenwatch.exe` dosyasını silin.

TokenWatch servis kurmaz. Windows açılınca başlatmayı yalnızca siz açarsanız `\TokenWatch` adlı bir zamanlanmış görev kurar; 2. adım bu görevi siler.

## English

**In short: TokenWatch sends no data off your computer.**

### No network access

- TokenWatch's source code has no network code: it does not use WinHTTP, WinINet, Winsock (sockets) or any URL download function. There is no server, account, telemetry or update check.
- Program signatures are checked with Windows' `WinVerifyTrust`. This check is set to use only Windows' cache (`WTD_CACHE_ONLY_URL_RETRIEVAL`). Nothing is downloaded for revocation lists.
- You can check this yourself: read the source and build it, or block outgoing connections for `tokenwatch.exe` in the firewall. TokenWatch keeps working the same way.

### What it reads

- It **does not read the content** of the protected files (cookies, passwords, session files). It only handles what Windows reports: which program opened which file.
- For signature checks it reads program and DLL files (signature and SHA-256 hash). These files hold no credentials.

### What it stores on your computer

Everything is in the `%ProgramData%\TokenWatch\` folder. Only administrators and SYSTEM can read this folder.

| File | Content |
|---|---|
| `events.jsonl` | For each alert: time, severity, action, rule, file path, process ID, program path; if present, access rights, DLL hash and reason. Its keys, its severity values and a few fixed names (the decoy, raw disk and event loss rules, an unknown program) are always Turkish; action and reason are in the language the app had at that time |
| `tokenwatch.log`, `tokenwatch.log.old` | Diagnostics log: start and error messages, short alert lines (with file and program paths) |
| `rules.ini` | Permissions and settings you gave |
| `decoys.txt` | Paths of the installed decoy files |

File paths contain your Windows user name (for example `C:\Users\<name>\...`). If you share a log when reporting a problem, know this, or remove the name first.

### Removal

1. Remove the decoys: "Remove" on the **Status** page, or `.\tokenwatch.exe --remove-decoys` in an administrator terminal.
2. Turn off starting with Windows: "Turn off" on the **Status** page, or `.\tokenwatch.exe --autostart-off` in an administrator terminal.
3. Close TokenWatch: **Exit** in the tray menu, or `.\tokenwatch.exe --stop`.
4. Delete the `%ProgramData%\TokenWatch\` folder and `tokenwatch.exe`.

TokenWatch does not install a service. Only if you turn on starting with Windows does it create a scheduled task named `\TokenWatch`; step 2 deletes it.
