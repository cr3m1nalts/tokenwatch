<div align="center">

<img src="assets/icons/app-256.png" width="128" alt="TokenWatch">

# TokenWatch

**See who touches your cookies, passwords and session files, the moment it happens.**

Watches browser cookies, saved passwords and Discord / Telegram / Steam sessions.<br>
If a program outside the allow list opens one, it alerts you with the process name and file path.

<br>

[![release](https://img.shields.io/github/v/release/cr3m1nalts/tokenwatch?label=release&color=0078d4)](https://github.com/cr3m1nalts/tokenwatch/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078d4)](#)
[![Downloads](https://img.shields.io/github/downloads/cr3m1nalts/tokenwatch/total?logo=github&label=Downloads&color=4c1)](https://github.com/cr3m1nalts/tokenwatch/releases)
[![License](https://img.shields.io/badge/License-MIT-f0883e)](LICENSE)
[![stars](https://img.shields.io/github/stars/cr3m1nalts/tokenwatch?logo=github&label=stars&color=0078d4)](https://github.com/cr3m1nalts/tokenwatch/stargazers)
<br>
[![C](https://img.shields.io/badge/C-C11-a8b9cc?logo=c&logoColor=white)](#)
[![GUI](https://img.shields.io/badge/GUI-Win32%20%2B%20Direct2D-black)](#)
[![ETW](https://img.shields.io/badge/Monitoring-ETW-555)](#)

<br>

**English** | [Türkçe](README.tr.md)

<br>

<img src="assets/demo.gif" width="800" alt="TokenWatch notification and Alerts window for a test program reading a decoy wallet file">

</div>

---

## What it does and does not do

TokenWatch is a small Windows tool that helps you notice information stealers.

**It does:**

- Watch the cookie and password files of Chrome, Edge, Brave and Firefox, and the session files of Discord, Telegram and Steam. Only apps installed on the computer are watched.
- Alert when a program outside the allow list opens or reads these files.
- Notice when another program reads these apps' memory, tries to inject code into them, or starts the browser with a debugging port.
- Report suspicious DLLs (unsigned, or with a signature that cannot be verified) loaded by these apps.
- Optionally install fake credential files (decoys). Any program that touches a decoy causes an alert.

**It does not:**

- **Block anything.** It does not stop the read, close the program or delete anything. It only tells you.
- Alert before the fact. Windows usually delivers the events to TokenWatch in less than a second. By the time you see the alert, the data may already be read.
- Replace an antivirus. It does not find or remove the malware.
- Connect to the internet or send any data. Details: [PRIVACY.md](PRIVACY.md).

## Install

1. Download `tokenwatch.exe` and `SHA256SUMS` from the [Releases](https://github.com/cr3m1nalts/tokenwatch/releases/latest) page.
2. Check that the file was not changed. Open PowerShell in the download folder and run:

   ```powershell
   Get-FileHash .\tokenwatch.exe -Algorithm SHA256
   ```

   Or in Command Prompt:

   ```cmd
   certutil -hashfile tokenwatch.exe SHA256
   ```

   The value must match the one in `SHA256SUMS` (upper or lower case does not matter). If it does not match, do not run the file.

   This only shows that the file is the one on the release page. To also check that it was built by GitHub Actions from the code in this repository, run this with the [GitHub CLI](https://cli.github.com/):

   ```powershell
   gh attestation verify .\tokenwatch.exe -R cr3m1nalts/tokenwatch
   ```

   The output must show `Verification succeeded!`. If it does not, do not run the file.
3. Move `tokenwatch.exe` to a folder only administrators can write to, for example `C:\Program Files\TokenWatch\`. The program runs as administrator. In a folder anyone can write to, such as Downloads, another program could replace it.
4. Run it. Windows asks for administrator permission; this is expected. TokenWatch reads file and process access from Windows kernel events (ETW), and only administrators can read them.

The exe is not code-signed. Windows may show "Windows protected your PC" (SmartScreen). If you checked the hash, choose "More info" and then "Run anyway".

Some antivirus programs (Norton, for example) may wrongly flag a new, unsigned exe as malware and delete it. If `gh attestation verify` above succeeds, the file is the one GitHub built from the code in this repository. You can report it with your antivirus's "report false positive" option. Do not turn the antivirus off; add an exception for the verified file only.

TokenWatch does not add itself to startup. To start it with Windows, press "Aç" (turn on) on the "Windows açılınca başlat" (start with Windows) row of the **Durum** page (or, in a terminal opened as administrator, `.\tokenwatch.exe --autostart-on`; `--autostart-off` turns it off). This adds a Task Scheduler task named `TokenWatch`: when you (only you) sign in, it starts as administrator without a UAC prompt, in the tray with the window closed.

The setting turns on only if the exe and every folder above it can be written by administrators only (for example `C:\Program Files\TokenWatch\`). The task runs whatever file is at that path as administrator at every sign-in; in a folder anyone can write to, such as Downloads, any program could replace the exe and get administrator rights. TokenWatch checks this again at every start; if the folder has become writable by everyone since, it deletes the task and warns you. With the setting off, start TokenWatch by hand each time you turn on the computer.

## Usage

When the program starts, its icon appears in the notification area (next to the clock). Click the icon to open the window. Closing the window does not stop monitoring. If you open the exe again while TokenWatch is running, no second copy starts; the open window is shown.

### Pages

The window is in Turkish. Page names and what they show:

- **Durum** (Status): unread alerts, whether process access monitoring is on, lost events, decoy files (Kur / Kaldır = Install / Remove button) and start with Windows (Aç / Kapat = Turn on / Turn off button).
- **Uyarılar** (Alerts): unread YÜKSEK alerts. Select one to see the details and what to do. Buttons: "Dosya konumunu aç" (open file location), "Bu programa izin ver…" (allow this program), "Okundu" (mark as read).
- **Güvenlik Geçmişi** (Security history): every logged alert, ORTA ones included. Filters: "Sadece YÜKSEK" (YÜKSEK only) and "Son 7 gün" (last 7 days). Double-click a row for details.
- **İzin ve Filtreler** (Allow and filters): programs you allowed (Kaldır = remove), protected apps (each can be turned on or off), and the "Ham disk erişimini kaydet" (log raw disk access) setting.
- **Hakkında** (About): version, license and the diagnostics log. When reporting a problem you can copy it with "Kopyala" (copy).

### YÜKSEK and ORTA

- **YÜKSEK** (high): probably theft. A balloon notification appears, the tray icon changes, and the alert goes to the "Uyarılar" page. Examples: a program that is not allowed read a protected file, a decoy file was opened, a protected file was moved or opened from a shadow copy, a program read the browser's memory or tried to inject code into it, the browser was started with a debugging port, a suspicious DLL was loaded into a protected app.
- **ORTA** (medium): worth a look, but not theft on its own. It is written to "Güvenlik Geçmişi" without a notification. Examples: a program opened a protected file but did not read it, a raw disk was opened (if that setting is on). The exception is a gap in TokenWatch's own monitoring (for example Windows dropped events under load): that shows a balloon, at most one a minute.

### What to do on a YÜKSEK alert

1. Check whether you know the program. "Dosya konumunu aç" shows its folder. If you know and trust it, you can allow it with "Bu programa izin ver…". Unsigned programs cannot be allowed from the window.
2. If you do not know it, treat every session on this computer as stolen. Stealers take everything on their list within seconds; one alert means all of it was taken.
3. Change passwords and sign out other sessions in this order: email first, then browser accounts, Discord, Telegram, Steam, Epic and other game launchers. If you have a crypto wallet, move the funds to a new wallet. The alert details also list steps for the specific app.
4. If you can, change the passwords from another, clean device. If the malware is still running, it can take the new passwords too. Scan the computer with an antivirus; TokenWatch does not remove malware.

### Decoy files

Decoys are fake files placed where stealers often look (Exodus, Electrum, Bitcoin, Ethereum and Atomic wallets, Opera, FileZilla, Epic Games Launcher). No legitimate program touches them, so opening one is always a YÜKSEK alert. A decoy is placed only if that app is not installed, and it never overwrites a file.

- To install or remove them: the "Kur" / "Kaldır" button on the **Durum** page.
- Or in a terminal opened as administrator:

  ```powershell
  .\tokenwatch.exe --install-decoys
  .\tokenwatch.exe --remove-decoys
  ```

Remove the decoys and turn off start with Windows before you remove TokenWatch from the computer.

### Stopping

- Right-click the tray icon and choose **Çıkış** (Exit).
- Or in a terminal opened as administrator: `.\tokenwatch.exe --stop`

Other command-line options: `--version` writes the version to the diagnostics log. `--no-audit` starts with process access monitoring off (for testing). `--autostart-on` / `--autostart-off` turn start with Windows on / off. TokenWatch is a window app; it does not print to the terminal, it writes its messages to the log file.

### Logs

Everything is in the `%ProgramData%\TokenWatch\` folder. Only administrators and SYSTEM can read this folder.

- `tokenwatch.log`: diagnostics log. If it is over 1 MB at start, it is renamed to `tokenwatch.log.old`.
- `events.jsonl`: one JSON line per alert (time, severity, action, rule, file path, process ID, program path).
- `rules.ini`: your settings (below).
- `decoys.txt`: list of the installed decoy files.

## Configuration (`rules.ini`)

Permissions you give in the window and settings you switch are written to `%ProgramData%\TokenWatch\rules.ini`. You can also edit the file by hand:

- Open Notepad as administrator. Changes take effect when TokenWatch restarts.
- Paths may use only these variables: `%LOCALAPPDATA%`, `%APPDATA%`, `%USERPROFILE%`, `%ProgramData%`, `%ProgramFiles%`, `%ProgramW6432%`, `%ProgramFiles(x86)%`, `%CommonProgramFiles%`, `%CommonProgramFiles(x86)%`, `%SystemRoot%`, `%windir%`. Their values come from Windows known folders, not from the environment (a non-admin can change environment variables); a path with any other variable is not loaded. List values are separated by `;`.
- If a path has non-ASCII letters, save the file as "UTF-16 LE". The file TokenWatch creates itself is already in this format.
- **Security:** a `rules.ini` or `decoys.txt` that a non-administrator can write to is not loaded. The file is moved aside as `rules.ini.guvenilmez` (or `decoys.txt.guvenilmez`) and a warning goes to the diagnostics log.

Built-in rule names: `chrome`, `edge`, `brave`, `firefox`, `discord`, `telegram`, `steam`.

### `[allow <rule>]`: add a permission to a rule

```ini
[allow discord]
; This program, or programs in this folder, may touch Discord's files.
; The program must have a valid signature; an unsigned program is not allowed here.
allow=C:\Program Files\BetterTool\tool.exe
; Programs under this folder never belong to the rule, even if an allow= above covers them.
exclude=C:\Program Files\BetterTool\plugins
; An exe in a user-writable allow folder must be signed by this signer.
; The signer name must contain every part (CN=..., O=...) of the pin exactly.
pin=CN=Discord Inc., O=Discord Inc.
; Every DLL this company signs stays quiet in the rule's processes (full name, exact).
signer=C=US, S=California, L=San Jose, O=Example Ltd, CN=Example Ltd
```

- `allow=`: an exact exe path or a folder. It gives access only: the app's own protection (process, DLL and debugging port checks) does not extend to these programs.
- `exclude=`: programs under these folders never belong to the rule (example: games in Steam's `steamapps` folder).
- `pin=`: only for allow folders that non-administrators can write to (Discord and Telegram are like this). The name in the exe's signing certificate must contain every part of the pin. Without a pin, any valid signature is enough. Chrome, Brave, Firefox, Discord, Telegram and Steam have built-in pins.
- `pinned=`: one exact exe and its signer, as `C:\path\tool.exe|CN=Example Ltd, O=Example Ltd`. "Bu programa izin ver…" writes this for a program in a folder non-administrators can write to. It covers the app's files and processes. If the program's signer changes, it alerts again. `%VAR%` is not accepted here.
- `signer=`: the certificate name, exactly as the "Ayrıca bu imzalayana güven" (also trust this signer) box shows it.

### `[dll <rule>]`: allow one DLL

```ini
[dll steam]
sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

Allows a DLL by its content (64 lowercase hex characters). If the file changes, it alerts again. The "Bu DLL'e izin ver…" (allow this DLL) button writes this.

### `[rule <name>]`: your own rule

```ini
[rule myapp]
prefix=%APPDATA%\MyApp\session
leaves=token.dat;cookies.db
allow=%LOCALAPPDATA%\Programs\MyApp
```

`prefix=` is the folder to protect; if the folder does not exist, the rule is skipped. `leaves=` are the file names to watch; empty or `*` means every file in the folder. `allow=`, `exclude=`, `pin=`, `pinned=` and `signer=` work here too. Programs in this section's `allow=` are the app itself: their processes are protected as well. At most 16 `leaves=` names (with more, every file is watched) and 4 `exclude=` folders (with more, the section's permissions are not applied).

### `[rule-off]`: turn rules off

```ini
[rule-off]
names=firefox;steam
```

### `[global]`

```ini
[global]
; May touch the files of every rule. The signature is not checked: use with care.
allow=D:\Tools\backup.exe
; Log raw disk opens as ORTA. Noisy, off by default.
raw_disk=1
```

The only way to allow an unsigned program is a `[global] allow=` entry, and it applies to all rules.

## Known limits

TokenWatch is a tool without a driver that watches file and process access. It does not replace an antivirus. It does not catch:

- **A program that starts the browser itself and injects code into it.** A program that starts the browser gets full access to it, and this does not create a separate "process open" event. If the program uses that access to inject code, the reads come from the browser itself.
- **A DLL that hides itself inside a program.** A DLL loaded into a program can unmap itself after loading and map a signed Windows DLL in its place. By then its code has already run, and TokenWatch's DLL check may not notice.
- **Code added to Discord's own files.** If a program changes Discord's `index.js` or `app.asar`, the signed Discord.exe itself reads and sends the token. This is the most common method of Discord token stealers. TokenWatch does not check the integrity of Discord's files; a changed Discord reading its own token looks like normal Discord. If you suspect this, uninstall and reinstall Discord.
- **Decoy locations are public.** The source code is open, so anyone can see where the decoys are. A stealer that never touches the decoys or the protected files is not seen. A narrow stealer that targets only one app without a rule (for example only Epic) is not seen either.
- **Alert delay.** Windows delivers events in batches; an alert usually comes in less than a second, sometimes later. Because TokenWatch does not block, the data is already read by then.
- **Malware with administrator rights.** It can stop TokenWatch, change its settings or hide events. There is no protection against this.
- **The first run of a newly written or updated program.** When a newly written exe runs for the first time, Windows adds another record to the exe's change journal. TokenWatch then cannot prove that the file is the one the process started from, and counts its signature as "doğrulanamadı" (not verified). If a program in a user-writable folder (for example Discord after an update) reads protected files during that first run, you may get a YÜKSEK alert, and the alert's "Bu programa izin ver" (allow this program) button is off. Close the program and open it again; the second run is verified.
- **Short (8.3) names.** Opens by short names such as `LOGIND~1` are checked after expanding them to the long name, but expansion is capped at 1000 per second. A program that uses up the cap and then opens protected files by their short names within the same second causes only an ORTA "kısa ad seli" (short-name flood) notice. Short names inside a shadow copy are not expanded at all.
- **Shadow copies and raw disk.** Reads from a shadow copy (VSS) by long name are seen. For raw disk reads only the disk open is seen, not what was read; this logging is off by default.
- **DLLs loaded from memory.** Code loaded straight from memory, not from a file, creates no DLL load event, and the DLL check does not see it.
- **Broad process access exemption.** `explorer.exe`, `sihost.exe` and `WmiPrvSE.exe` can access the browser and other protected processes without an alert, because Windows does this all the time for status information. Malware that first injects code into one of these can reach the browser from there without an alert. The exemption will be narrowed after real use is measured.
- **Access that creates no read event.** A program that opens a file by its file ID (`OpenFileById`) instead of its path may not be recognized as touching a protected file. A program that maps a file into memory and reads it creates no read event when the pages are already cached; only an ORTA "açtı" (opened) is seen.
- **Process access without `OpenProcess`.** Windows reports only `OpenProcess` calls. A program that gets access by walking processes another way, or by copying an existing browser handle out of an unprotected process, may not be seen.
- **Code injection through a thread.** TokenWatch watches process opens (`OpenProcess`), not thread opens (`OpenThread`). A program that opens one of the browser's threads and makes it run code (`SetThreadContext`, `QueueUserAPC`) is not seen.
- **Event floods.** A program that fills TokenWatch's tracking table by opening many files or folders, or slows down the event stream, can make it lose track of a protected file or make Windows drop events. TokenWatch reports this with an ORTA "olayları kaçırdı" (missed events) notice, but cannot judge a read made in the meantime.
- **Discord's Node debug entry points.** TokenWatch checks browsers for a debug port. For Discord, the `--inspect` switches and the `ELECTRON_RUN_AS_NODE` and `NODE_OPTIONS` environment variables are not checked.
- **Starting with a separate administrator account.** If you sign in with a standard account and type another administrator account's password at the UAC prompt, TokenWatch watches the administrator's profile, not yours, and installs the decoys there. Your browser and app files are then not watched. Use TokenWatch from an account that is itself an administrator.
- **A console opened before TokenWatch.** If you run a console program from a protected app's folder (for example Steam) in a terminal opened before TokenWatch started, you may see a false YÜKSEK "tam erişim isteği" (full access request). The reason: TokenWatch does not know who started a process that was already running before it, so the terminal's console window cannot be recognized as the program's own console. This is rare when TokenWatch starts with Windows.
- **Signed programs under Program Files.** A validly signed program under `C:\Program Files` can read the browser's memory without an alert, because many legitimate tools do this. Malware can use such a program, for example `node.exe` or `python.exe` with its own script. Reads of the protected files by these programs still alert.
- **Folders moved with a link.** If a protected folder is behind a junction or symbolic link, or AppData is redirected, TokenWatch watches the real place too, but it looks only once, at start. Restart TokenWatch after you move a folder. If the app's program folder itself is behind a link, the app may be reported for reading its own files.
- **More than one signed-in user.** TokenWatch watches the account that started it. If another user starts it in a second session (fast user switching), it shows a message and does not watch that account.
- **Drives added later.** Paths on a drive (USB, VHD) that is mounted or gets a new letter after TokenWatch starts may not resolve correctly. Restart TokenWatch in that case.

## Building from source

You need Visual Studio 2022 (or Build Tools) with the "Desktop development with C++" workload, and CMake 3.20 or newer. There are no other dependencies.

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release
```

The exe is created at `build\Release\tokenwatch.exe`. The unit tests do not use ETW events; they run on fake events.

## License

MIT. See [LICENSE](LICENSE).
