#ifndef TW_LANG_H
#define TW_LANG_H
/* UI strings in Turkish and English. Data tokens (jsonl, rules.ini, rule names) are not here. */

#include <windows.h>

typedef enum { LANG_UNSET = 0, LANG_TR, LANG_EN } tw_lang;

/* One row per string: X(id, Turkish, English). A new group goes into LANG_STRINGS and str_id. */

/* Severity labels */
#define LANG_SEVERITY(X) \
    X(S_SEV_HIGH, L"YÜKSEK", L"HIGH") \
    X(S_SEV_MEDIUM, L"ORTA", L"MEDIUM") \
    X(S_SEV_NONE, L"YOK", L"NONE")

/* Alert actions: shorter than 64 characters in both languages (history action[64]). */
#define LANG_ACTIONS(X) \
    X(S_ACT_OPEN, L"açtı", L"opened") \
    X(S_ACT_READ, L"okudu", L"read") \
    X(S_ACT_MOVE, L"taşıdı", L"moved") \
    X(S_ACT_LINK, L"bağlantı oluşturdu", L"created a hard link") \
    X(S_ACT_SHADOW_OPEN, L"gölge kopyadan açtı", L"opened from a shadow copy") \
    X(S_ACT_RAW_OPEN, L"ham diski açtı", L"opened the raw disk") \
    X(S_ACT_INJECT, L"enjeksiyon girişimi", L"injection attempt") \
    X(S_ACT_DUP_HANDLE, L"tanıtıcı kopyalama", L"handle copying") \
    X(S_ACT_MEM_READ, L"bellek okuma", L"memory read") \
    X(S_ACT_FULL_ACCESS, L"tam erişim isteği", L"full access request") \
    X(S_ACT_START_UNREAD, \
      L"başlattı (komut satırı okunamadı)", \
      L"started (command line unreadable)") \
    X(S_ACT_START_DEBUG, L"hata ayıklama portuyla başlattı", L"started with a debugging port") \
    X(S_ACT_DLL_SUSPECT, L"şüpheli DLL yüklendi", L"suspicious DLL loaded") \
    X(S_ACT_DLL_UNVERIFIED, L"DLL doğrulanamadı", L"DLL not verified") \
    X(S_ACT_LOST, \
      L"olayları kaçırdı", \
      L"missed events") \
    X(S_ACT_APPDATA, \
      L"AppData klasörü yönlendirilmiş", \
      L"AppData folder is redirected") \
    X(S_ACT_STOP_SQUATTED, \
      L"durdurma nesnesi ele geçirilmiş", \
      L"stop object was taken over") \
    X(S_ACT_STOPPED, \
      L"izleme durdu", \
      L"monitoring stopped")

/* Alert reasons: English never longer than Turkish, very short words aside (DECISION_WHY_CCH). */
#define LANG_REASONS(X) \
    X(S_WHY_OTHER_OPENER, \
      L"açan başka süreç: %ls pid %lu, %llu ms önce; okuma bayrakları 0x%lX", \
      L"opened by another: %ls pid %lu, %llu ms ago; read flags 0x%lX") \
    X(S_WHY_MAP, L"eşleme", L"map") \
    X(S_WHY_HOLD, L"tutma", L"hold") \
    X(S_WHY_NO_PATH, L"yol yok", L"no path") \
    X(S_WHY_WRITE_ACL, L"yazma izni", L"write ACL") \
    X(S_WHY_SIGNATURE, L"imza", L"signature") \
    X(S_WHY_CLEANED_UP, \
      L" (süreç kapandı, dosya silindi; exe imzalı)", \
      L" (process exited, file deleted; exe signed)") \
    X(S_WHY_LOST_DLL, \
      L"DLL denetim kuyruğu doldu: %ld yükleme denetlenmedi", \
      L"DLL check queue full: %ld loads not checked") \
    X(S_WHY_LOST_TABLE, \
      L"izleme tablosu doldu: %ld açık dosya izlemeden çıktı; okumaları ve taşınmaları görülmeyecek", \
      L"watch table full: %ld open files dropped; their reads and moves will not be seen") \
    X(S_WHY_LOST_SHORT, \
      L"kısa ad seli: %ld yol (~) çözülmeden geçti; bu yollardan okumalar görülmemiş olabilir", \
      L"short name flood: %ld paths (~) not resolved; reads through them may be missed") \
    X(S_WHY_LOST_HASH, \
      L"imza denetimi seli: %ld süreç imzası denetlenmeden güvenilmez sayıldı", \
      L"signature check flood: %ld processes untrusted without a check") \
    X(S_WHY_LOST_PROCS, \
      L"süreç tablosu doldu: %ld süreç kaydedilmedi; bunlar bilinmeyen sayıldı, DLL denetimleri atlandı", \
      L"process table full: %ld processes not recorded; treated as unknown, DLL checks skipped") \
    X(S_WHY_LOST_SIGNERS, \
      L"imzacı tablosu doldu: %ld imzalı süreç imzasız sayıldı", \
      L"signer table full: %ld processes seen as unsigned") \
    X(S_WHY_LOST_ETW, \
      L"ETW: son %d sn: %lu olay, %lu tampon kayboldu; bu sürede dosya okumaları görülmemiş olabilir", \
      L"ETW: last %d s: %lu events, %lu buffers lost; file reads in that time may be missed") \
    X(S_WHY_APPDATA, \
      L"AppData bu hesapta başka bir klasöre yönlendirilmiş; iki konum da izleniyor. Bunu siz yapmadıysanız bir program izlemeyi atlatmaya çalışmış olabilir", \
      L"AppData is redirected to another folder for this account; both places are monitored. If you did not do this, a program may be evading monitoring") \
    X(S_WHY_STOP_SQUATTED, \
      L"başka bir program Global\\TokenWatch-stop nesnesini önce oluşturdu; izleme sürüyor ama tokenwatch --stop bu oturumu durduramaz", \
      L"another program created Global\\TokenWatch-stop first; monitoring continues, but tokenwatch --stop cannot stop this run") \
    X(S_WHY_ETW_STOPPED, \
      L"ETW oturumu beklenmedik şekilde kapandı; TokenWatch artık izlemiyor", \
      L"the ETW session closed unexpectedly; TokenWatch no longer monitors")

/* Language choice */
#define LANG_UI(X) \
    X(S_UI_LANGUAGE, L"Dil", L"Language") \
    X(S_LANG_NAME, L"Türkçe", L"English") \
    X(S_LANG_PROMPT, L"Dil seçin / Choose a language", L"Dil seçin / Choose a language")

/* Pseudo rule names, display only (rules_display_name) */
#define LANG_RULE_NAMES(X) \
    X(S_RULE_DECOY, L"tuzak", L"decoy") \
    X(S_RULE_RAW_DISK, L"ham disk", L"raw disk") \
    X(S_RULE_EVENT_LOSS, L"olay kaybı", L"event loss")

/* Response guides (rules.c) */
#define LANG_GUIDES(X) \
    X(S_GUIDE_BROWSER, L"Tarayıcı", L"Browser") \
    X(S_GUIDE_BROWSER_TEXT, \
      L"Tarayıcıda kayıtlı tüm şifreleri çalınmış sayın. Önce e-posta hesabınızın, sonra diğer " \
      L"hesaplarınızın şifresini değiştirin ve tüm cihazlardan çıkış yapın. " \
      L"Google: Hesap → Güvenlik → Cihazlarınız. Microsoft: Hesap → Güvenlik → Her yerden çıkış yap.", \
      L"Treat every password saved in the browser as stolen. Change the password of your email account " \
      L"first, then of your other accounts, and sign out on all devices. " \
      L"Google: Google Account → Security & sign-in → Your devices. " \
      L"Microsoft: Microsoft account → Security → Advanced security options, then sign out everywhere.") \
    X(S_GUIDE_DISCORD, L"Discord", L"Discord") \
    X(S_GUIDE_DISCORD_TEXT, \
      L"Şifrenizi değiştirin (bu, tüm oturum token'larını geçersiz kılar), ardından " \
      L"Ayarlar → Cihazlar bölümünden tanımadığınız cihazları çıkarın.", \
      L"Change your password (this invalidates all session tokens), then remove the devices you do not " \
      L"recognize under User Settings → Devices.") \
    X(S_GUIDE_TELEGRAM, L"Telegram", L"Telegram") \
    X(S_GUIDE_TELEGRAM_TEXT, \
      L"Ayarlar → Cihazlar → Diğer tüm oturumları sonlandır.", \
      L"Settings → Devices → Terminate All Other Sessions.") \
    X(S_GUIDE_STEAM, L"Steam", L"Steam") \
    X(S_GUIDE_STEAM_TEXT, \
      L"Steam Guard → Diğer tüm cihazların yetkisini kaldır, ardından şifrenizi değiştirin.", \
      L"Account Details → Manage Steam Guard → Deauthorize all other devices, then change your password.") \
    X(S_GUIDE_ALL, \
      L"Önce: bu bilgisayardaki tüm oturumları çalınmış sayın", \
      L"First: treat every session on this computer as stolen") \
    X(S_GUIDE_ALL_TEXT, \
      L"Stealer'lar listelerindeki her şeyi saniyeler içinde toplar; tek bir uyarı, hepsinin " \
      L"alındığı anlamına gelir. Sırayla: önce e-posta, sonra tarayıcı hesapları, Discord, Telegram, " \
      L"Steam, Epic ve diğer oyun başlatıcıları. Kripto cüzdanı varsa fonları yeni bir cüzdana taşıyın.", \
      L"Stealers collect everything on their list within seconds; a single alert means all of it was " \
      L"taken. In this order: email first, then browser accounts, Discord, Telegram, Steam, Epic and other " \
      L"game launchers. If you have a crypto wallet, move the funds to a new wallet.") \
    X(S_GUIDE_GENERIC, L"Diğer uygulama", L"Other app") \
    X(S_GUIDE_GENERIC_TEXT, \
      L"Bu uygulamada açık tüm oturumları kapatın ve şifrenizi değiştirin.", \
      L"Sign out of every open session in this app and change your password.")

/* rules.ini and decoys.txt loading (rules.c, stderr) */
#define LANG_INI(X) \
    X(S_INI_TOO_LONG, \
      L"rules.ini [%ls]: %ls çok uzun, yok sayıldı\n", \
      L"rules.ini [%ls]: %ls is too long, ignored\n") \
    X(S_INI_BAD_PATH, \
      L"rules.ini [%ls]: geçersiz yol: %ls\n", \
      L"rules.ini [%ls]: invalid path: %ls\n") \
    X(S_INI_MAX_ENTRIES, \
      L"rules.ini [%ls]: en fazla %d %ls\n", \
      L"rules.ini [%ls]: at most %d %ls\n") \
    X(S_INI_ENTRY_TOO_LONG, \
      L"rules.ini [%ls]: %ls çok uzun, atlandı\n", \
      L"rules.ini [%ls]: %ls is too long, skipped\n") \
    X(S_INI_BAD_PINNED, \
      L"rules.ini [%ls]: geçersiz pinned girdisi: %ls\n", \
      L"rules.ini [%ls]: invalid pinned entry: %ls\n") \
    X(S_INI_NOT_APPLIED, \
      L"rules.ini [%ls]: izinler uygulanmadı\n", \
      L"rules.ini [%ls]: permissions not applied\n") \
    X(S_INI_BAD_NAME, \
      L"rules.ini [%ls]: ad boş, tekrar eden ya da kural sınırı dolu\n", \
      L"rules.ini [%ls]: name empty or already used, or rule limit reached\n") \
    X(S_INI_NO_FOLDER, \
      L"rules.ini [%ls]: klasör yok ya da geçersiz yol, atlandı: %ls\n", \
      L"rules.ini [%ls]: folder missing or invalid path, skipped: %ls\n") \
    X(S_INI_MAX_LEAVES, \
      L"rules.ini [%ls]: leaves en fazla %d ad; klasördeki her dosya izlenecek\n", \
      L"rules.ini [%ls]: leaves takes at most %d names; every file in the folder will be monitored\n") \
    X(S_INI_BAD_HASH, \
      L"rules.ini [%ls]: geçersiz özet: %ls\n", \
      L"rules.ini [%ls]: invalid hash: %ls\n") \
    X(S_INI_MAX_HASHES, \
      L"rules.ini [%ls]: en fazla %d özet\n", \
      L"rules.ini [%ls]: at most %d hashes\n") \
    X(S_INI_MANY_SECTIONS, \
      L"rules.ini: bölüm listesi çok uzun, sondaki bölümler okunmadı\n", \
      L"rules.ini: section list too long, the last sections were not read\n") \
    X(S_INI_NO_RULE, \
      L"rules.ini [%ls]: böyle etkin bir kural yok\n", \
      L"rules.ini [%ls]: no such active rule\n") \
    X(S_INI_UNKNOWN_SECTION, \
      L"rules.ini: bilinmeyen bölüm [%ls]\n", \
      L"rules.ini: unknown section [%ls]\n") \
    X(S_INI_DIR_WRITABLE, \
      L"uyarı: %ls yönetici olmayanlarca yazılabiliyor, kurallar yüklenmedi\n", \
      L"warning: %ls is writable by non-administrators, rules not loaded\n") \
    X(S_INI_NO_ACL, \
      L"uyarı: %ls izinleri okunamadı, yüklenmedi\n", \
      L"warning: permissions of %ls could not be read, not loaded\n") \
    X(S_INI_NOT_MOVED, \
      L"uyarı: %ls kenara taşınamadı (%lu)\n", \
      L"warning: %ls could not be moved aside (%lu)\n") \
    X(S_INI_FILE_WRITABLE, \
      L"uyarı: %ls yönetici olmayan biri tarafından yazılabiliyor, yüklenmedi\n", \
      L"warning: %ls is writable by a non-administrator, not loaded\n") \
    X(S_INI_APPLIED, L"rules.ini uygulandı: %ls\n", L"rules.ini applied: %ls\n")

/* Tray, balloon and console (alert.c) */
#define LANG_ALERT(X) \
    X(S_ALERT_UNKNOWN_EXE, L"<bilinmiyor>", L"<unknown>") \
    X(S_ALERT_LOG_FAILED, \
      L"uyarı: kayıt yazılamadı: %ls\n", \
      L"warning: could not write the log: %ls\n") \
    X(S_ALERT_DECOY_HIT, \
      L"  Tuzak açıldı: makinede büyük olasılıkla stealer var. Hepsini uygulayın:\n", \
      L"  A decoy was opened: this computer very likely has a stealer. Do all of these:\n") \
    X(S_ALERT_TIP, L"TokenWatch izliyor", L"TokenWatch is monitoring") \
    X(S_ALERT_TIP_UNREAD, L"TokenWatch: %d okunmamış uyarı", L"TokenWatch: unread alerts: %d") \
    X(S_ALERT_NOTICE_TITLE, L"TokenWatch — izleme uyarısı", L"TokenWatch — monitoring warning") \
    X(S_ALERT_NOTICE_TEXT, \
      L"%ls. Ayrıntılar Güvenlik Geçmişi'nde.", \
      L"%ls. Details are in Security History.") \
    X(S_ALERT_BALLOON_TITLE, L"TokenWatch — şüpheli erişim", L"TokenWatch — suspicious access") \
    X(S_ALERT_BALLOON_TEXT, \
      L"%ls, %ls verisini %ls. Ayrıntılar için tıklayın.", \
      L"%ls, %ls data: %ls. Click for details.") \
    X(S_ALERT_UNKNOWN_PROCESS, L"Bilinmeyen süreç", L"Unknown process") \
    X(S_ALERT_QUEUE_FULL, \
      L"uyarı: kuyruk doldu, %ld uyarı kayboldu\n", \
      L"warning: queue full, %ld alerts lost\n") \
    X(S_ALERT_EXIT, L"Çıkış", L"Exit") \
    X(S_ALERT_NO_TRAY, \
      L"uyarı: tepsi simgesi eklenemedi; görev çubuğu hazır olunca yeniden denenecek\n", \
      L"warning: could not add the tray icon; will retry when the taskbar is ready\n")

/* Decoy install and removal (decoy.c) */
#define LANG_DECOY(X) \
    X(S_DECOY_NO_ENV, \
      L"hata: ortam değişkenleri okunamadı\n", \
      L"error: could not read the environment variables\n") \
    X(S_DECOY_NO_DIR, L"hata: %ls hazırlanamadı (%lu)\n", L"error: could not prepare %ls (%lu)\n") \
    X(S_DECOY_ALREADY, \
      L"tuzaklar zaten kurulu. Önce --remove-decoys çalıştırın.\n", \
      L"decoys are already installed. Run --remove-decoys first.\n") \
    X(S_DECOY_NO_MANIFEST, \
      L"hata: manifest yazılamadı: %ls\n", \
      L"error: could not write the manifest: %ls\n") \
    X(S_DECOY_PROFILE, L"profil: %ls\n", L"profile: %ls\n") \
    X(S_DECOY_SKIPPED, \
      L"  atlandı (uygulama kurulu): %ls\n", \
      L"  skipped (app is installed): %ls\n") \
    X(S_DECOY_MKDIR_FAILED, \
      L"  hata: klasör oluşturulamadı (%lu): %ls\n", \
      L"  error: could not create the folder (%lu): %ls\n") \
    X(S_DECOY_WRITE_FAILED, \
      L"  hata: dosya yazılamadı (%lu): %ls\n", \
      L"  error: could not write the file (%lu): %ls\n") \
    X(S_DECOY_CREATED, L"  oluşturuldu: %ls\n", L"  created: %ls\n") \
    X(S_DECOY_INSTALLED, L"%d tuzak kuruldu.\n", L"decoys installed: %d\n") \
    X(S_DECOY_MANIFEST_WRITABLE, \
      L"hata: %ls yönetici olmayan biri tarafından yazılabiliyor; kullanılmadı\n", \
      L"error: %ls is writable by a non-administrator; not used\n") \
    X(S_DECOY_NONE, L"kurulu tuzak yok\n", L"no decoys installed\n") \
    X(S_DECOY_REFUSED, \
      L"  reddedildi (bilinen tuzak yolu değil): %ls\n", \
      L"  refused (not a known decoy path): %ls\n") \
    X(S_DECOY_DELETED, L"  silindi: %ls\n", L"  deleted: %ls\n") \
    X(S_DECOY_DELETE_FAILED, \
      L"  hata: silinemedi (%lu): %ls\n", \
      L"  error: could not delete (%lu): %ls\n") \
    X(S_DECOY_LEFT, \
      L"%d kayıt işlenemedi; manifest yerinde bırakıldı: %ls\n", \
      L"%d entries could not be processed; manifest left in place: %ls\n") \
    X(S_DECOY_REMOVED, L"%d tuzak kaldırıldı\n", L"decoys removed: %d\n")

/* Status headline (status.c) */
#define LANG_STATUS(X) \
    X(S_STATUS_LIMITED, L"kısıtlı", L"limited") \
    X(S_STATUS_ON, L"açık", L"on") \
    X(S_STATUS_UNREAD, L"İzleme %ls · %d okunmamış uyarı", L"Monitoring %ls · unread alerts: %d") \
    X(S_STATUS_NO_UNREAD, \
      L"İzleme %ls · okunmamış uyarı yok", \
      L"Monitoring %ls · no unread alerts") \
    X(S_STATUS_JUST_NOW, L"az önce", L"just now") \
    X(S_STATUS_MINUTES, L"%llu dakika önce", L"%llu min ago") \
    X(S_STATUS_HOURS, L"%llu saat önce", L"%llu h ago") \
    X(S_STATUS_DAYS, L"%llu gün önce", L"%llu d ago") \
    X(S_STATUS_WATCHED, L"%d uygulama izleniyor", L"Apps monitored: %d") \
    X(S_STATUS_WATCHED_LAST, \
      L"%d uygulama izleniyor · son olay %ls", \
      L"Apps monitored: %d · last event %ls")

/* paths.c */
#define LANG_PATHS(X) \
    X(S_PATHS_MOVED_ASIDE, \
      L"uyarı: %ls yönetici olmayan biri tarafından hazırlanmıştı; kenara taşındı: %ls\n", \
      L"warning: %ls had been prepared by a non-administrator; moved aside: %ls\n")

/* main.c */
#define LANG_MAIN(X) \
    X(S_MAIN_WARN, \
      L"uyarı: %ls\n", \
      L"warning: %ls\n") \
    X(S_MAIN_ERROR, \
      L"hata: %ls\n", \
      L"error: %ls\n") \
    X(S_MAIN_USAGE, \
      L"kullanım: tokenwatch [--version | --install-decoys | --remove-decoys | --no-audit | --stop | --autostart-on | --autostart-off]\nargümansız: izlemeyi başlatır (yönetici gerekir)\n--no-audit: süreç erişimi izlemesi kapalı başlatır (test için)\n--stop: çalışan TokenWatch'u düzgünce kapatır\n--autostart-on / --autostart-off: Windows açılınca başlatmayı açar / kapatır\n", \
      L"usage: tokenwatch [--version | --install-decoys | --remove-decoys | --no-audit | --stop | --autostart-on | --autostart-off]\nno arguments: start monitoring (needs administrator)\n--no-audit: start with process access monitoring off (for testing)\n--stop: close the running TokenWatch cleanly\n--autostart-on / --autostart-off: turn start with Windows on / off\n") \
    X(S_MAIN_NOT_RUNNING, \
      L"çalışan TokenWatch bulunamadı (%lu)\n", \
      L"no running TokenWatch found (%lu)\n") \
    X(S_MAIN_NO_EXE_PATH, \
      L"hata: exe yolu alınamadı (%lu)\n", \
      L"error: could not get the exe path (%lu)\n") \
    X(S_MAIN_TASK_FAILED, \
      L"hata: Görev Zamanlayıcı görevi %ls (0x%08lX)\n", \
      L"error: the Task Scheduler task %ls (0x%08lX)\n") \
    X(S_MAIN_NOT_CREATED, \
      L"oluşturulamadı", \
      L"could not be created") \
    X(S_MAIN_NOT_DELETED, \
      L"silinemedi", \
      L"could not be deleted") \
    X(S_MAIN_AUTOSTART_SET, \
      L"Windows açılınca başlatma %ls.\n", \
      L"Start with Windows %ls.\n") \
    X(S_MAIN_TURNED_ON, \
      L"açıldı", \
      L"turned on") \
    X(S_MAIN_TURNED_OFF, \
      L"kapatıldı", \
      L"turned off") \
    X(S_MAIN_NOT_TURNED_OFF, \
      L"kapatılamadı", \
      L"could not be turned off") \
    X(S_MAIN_TASK_UNSAFE, \
      L"uyarı: başlatma görevinin exe'si güvenli bir yerde değil; Windows açılınca başlatma %ls (0x%08lX)\n", \
      L"warning: the exe of the startup task is not in a safe place; start with Windows %ls (0x%08lX)\n") \
    X(S_MAIN_TASK_UNSAFE_OFF, \
      L"Windows açılınca başlatma görevinin çalıştırdığı exe ya da üstündeki bir klasör artık yönetici olmayanlarca yazılabiliyor (ya da exe yerinde değil). Herhangi bir program exe'yi değiştirip bir sonraki oturum açılışında yönetici yetkisi alabileceği için Windows açılınca başlatma kapatıldı. Exe'yi C:\\Program Files\\TokenWatch gibi yalnızca yöneticilerin yazabildiği bir klasöre taşıyıp ayarı yeniden açın.", \
      L"The exe run by the start with Windows task, or a folder above it, is now writable by non-administrators (or the exe is gone). Any program could replace the exe and get administrator rights at the next logon, so start with Windows was turned off. Move the exe to a folder only administrators can write, such as C:\\Program Files\\TokenWatch, and turn the setting on again.") \
    X(S_MAIN_TASK_UNSAFE_STUCK, \
      L"Windows açılınca başlatma görevinin çalıştırdığı exe ya da üstündeki bir klasör artık yönetici olmayanlarca yazılabiliyor, ama Windows açılınca başlatma kapatılamadı. Görev Zamanlayıcı'dan TokenWatch görevini silin ya da exe'yi yalnızca yöneticilerin yazabildiği bir klasöre taşıyın.", \
      L"The exe run by the start with Windows task, or a folder above it, is now writable by non-administrators, but start with Windows could not be turned off. Delete the TokenWatch task in Task Scheduler, or move the exe to a folder only administrators can write.") \
    X(S_MAIN_WATCHED_PROFILE, \
      L"izlenen profil: %ls\n", \
      L"monitored profile: %ls\n") \
    X(S_MAIN_RULE, \
      L"  kural %-9ls %ls\n", \
      L"  rule %-9ls %ls\n") \
    X(S_MAIN_DECOY_COUNT, \
      L"  tuzak dosyası: %d\n", \
      L"  decoy files: %d\n") \
    X(S_MAIN_NO_TIMER, \
      L"uyarı: kayıp denetimi zamanlayıcısı kurulamadı (%lu)\n", \
      L"warning: could not set the loss check timer (%lu)\n") \
    X(S_MAIN_ETW_CLOSED, \
      L"uyarı: ETW oturumu beklenmedik şekilde kapandı\n", \
      L"warning: the ETW session closed unexpectedly\n") \
    X(S_MAIN_WAIT_FAILED, \
      L"hata: bekleme başarısız (%lu)\n", \
      L"error: wait failed (%lu)\n") \
    X(S_MAIN_NO_MODULES, \
      L"uyarı: %lu (%ls) modülleri okunamadı (%lu); DLL'leri denetlenmedi\n", \
      L"warning: could not read the modules of %lu (%ls) (%lu); its DLLs were not checked\n") \
    X(S_MAIN_NEED_ADMIN, \
      L"yönetici yetkisi gerekli. Terminali yönetici olarak açın.", \
      L"administrator rights required. Open the terminal as administrator.") \
    X(S_MAIN_START_FAILED, \
      L"başlatılamadı (%lu)", \
      L"could not start (%lu)") \
    X(S_MAIN_RUNNING_ELSEWHERE, \
      L"TokenWatch zaten çalışıyor, ama penceresi bu oturumda değil (başka bir kullanıcı başlatmış olabilir). Bu hesabın dosyaları şu anda izlenmiyor.", \
      L"TokenWatch is already running, but its window is not in this session (another user may have started it). This account's files are not being monitored now.") \
    X(S_MAIN_NO_DEBUG_PRIV, \
      L"uyarı: SeDebugPrivilege açılamadı (%lu); bazı sistem süreçleri 'bilinmiyor' görünebilir\n", \
      L"warning: could not enable SeDebugPrivilege (%lu); some system processes may show as 'unknown'\n") \
    X(S_MAIN_NO_DATA_DIR, \
      L"%%ProgramData%%\\TokenWatch hazırlanamadı (%lu)", \
      L"could not prepare %%ProgramData%%\\TokenWatch (%lu)") \
    X(S_MAIN_NO_WINDOW, \
      L"uyarı: pencere oluşturulamadı (%lu); tepsi simgesi pencere açmayacak\n", \
      L"warning: could not create the window (%lu); the tray icon will not open one\n") \
    X(S_MAIN_NO_DLL_CHECK, \
      L"uyarı: DLL denetimi başlatılamadı (%lu); DLL yüklemeleri denetlenmeyecek\n", \
      L"warning: could not start the DLL check (%lu); DLL loads will not be checked\n") \
    X(S_MAIN_ETW_FAILED, \
      L"ETW oturumu açılamadı (%lu)", \
      L"could not open the ETW session (%lu)") \
    X(S_MAIN_NO_SCAN, \
      L"uyarı: açılış DLL taraması başlatılamadı (%lu)\n", \
      L"warning: could not start the startup DLL scan (%lu)\n") \
    X(S_MAIN_MONITORING, \
      L"izleniyor (çıkmak için tepsi > Çıkış ya da tokenwatch --stop)\n", \
      L"monitoring (to quit: tray > Exit, or tokenwatch --stop)\n") \
    X(S_MAIN_ETW_ENDED_NOTICE, \
      L"İzleme oturumu (ETW) beklenmedik şekilde kapandı; TokenWatch artık izlemiyor ve kapanacak. Başka bir yönetici aracı oturumu durdurmuş olabilir. TokenWatch'ı yeniden başlatın.", \
      L"The monitoring session (ETW) closed unexpectedly; TokenWatch no longer monitors and will close. Another administrator tool may have stopped the session. Start TokenWatch again.") \
    X(S_MAIN_SESSION_CLOSED, \
      L"oturum kapatıldı\n", \
      L"session closed\n") \
    X(S_MAIN_LOG_STARTED, \
      L"--- %04u-%02u-%02u %02u:%02u:%02u tokenwatch %ls başladı\n", \
      L"--- %04u-%02u-%02u %02u:%02u:%02u tokenwatch %ls started\n") \
    X(S_MAIN_NO_AUDIT, \
      L"Süreç erişimi izleme kapalı (--no-audit).\n", \
      L"Process access monitoring is off (--no-audit).\n") \
    X(S_MAIN_LANG_NOT_SAVED, \
      L"uyarı: dil seçimi rules.ini'ye yazılamadı; sonraki açılışta yeniden sorulacak\n", \
      L"warning: could not write the language choice to rules.ini; it will be asked again at the next start\n")

/* proc.c */
#define LANG_PROC(X) \
    X(S_PROC_BAD_SIGNATURE, \
      L"not: imza geçersiz, izinli sayılmayacak: %ls\n", \
      L"note: invalid signature, will not be allowed: %ls\n") \
    X(S_PROC_UNVERIFIED, \
      L"not: süreç imajı doğrulanamadı (%ls), izinli sayılmayacak: %ls\n", \
      L"note: process image not verified (%ls), will not be allowed: %ls\n") \
    X(S_PROC_NO_BUDGET, \
      L"not: imza denetim bütçesi bitti, izinli sayılmayacak: %ls\n", \
      L"note: signature check budget used up, will not be allowed: %ls\n") \
    X(S_PROC_SIGNERS_FULL, \
      L"not: imzacı tablosu dolu, izinli sayılmayacak: %ls\n", \
      L"note: signer table full, will not be allowed: %ls\n")

/* procguard.c */
#define LANG_PROCGUARD(X) \
    X(S_PROCGUARD_NO_OPEN, \
      L"not: komut satırı için süreç açılamadı (pid %lu, hata %lu)\n", \
      L"note: could not open the process for its command line (pid %lu, error %lu)\n") \
    X(S_PROCGUARD_UNREAD, \
      L"not: komut satırı okunamadı (pid %lu, durum 0x%08lx)\n", \
      L"note: could not read the command line (pid %lu, status 0x%08lx)\n")

/* dllcheck.c (S_DLL_* details end up inside the DECISION_WHY_CCH alert reason) */
#define LANG_DLLCHECK(X) \
    X(S_DLL_OPENPROCESS, \
      L"OpenProcess hata %lu", \
      L"OpenProcess error %lu") \
    X(S_DLL_NT_PATH, \
      L"NT yolu çevrilemedi", \
      L"NT path not converted") \
    X(S_DLL_EXITED, \
      L"süreç çıktı", \
      L"process exited") \
    X(S_DLL_STATE, \
      L"durum=0x%lX tür=0x%lX ayırma %ls, ad %lu", \
      L"state=0x%lX type=0x%lX alloc %ls, name %lu") \
    X(S_DLL_AT_BASE, \
      L"tabanda", \
      L"at base") \
    X(S_DLL_ELSEWHERE, \
      L"başka", \
      L"elsewhere") \
    X(S_DLL_VQUERY, \
      L"VirtualQueryEx hata %lu", \
      L"VirtualQueryEx error %lu") \
    X(S_DLL_USN_NONE, \
      L"USN seviye %d kaydı yok", \
      L"no USN record at level %d") \
    X(S_DLL_USN_REASON, \
      L"USN seviye %d neden 0x%08lX %+lld ms", \
      L"USN level %d reason 0x%08lX %+lld ms") \
    X(S_DLL_NO_JOURNAL, \
      L"USN günlüğü yok", \
      L"no USN journal") \
    X(S_DLL_NO_LOAD_TIME, \
      L"yükleme zamanı yok", \
      L"no load time") \
    X(S_DLL_LEVEL_OPEN, \
      L"seviye %d klasörü açılamadı", \
      L"level %d folder not opened") \
    X(S_DLL_FOLDER, \
      L"klasör", \
      L"folder") \
    X(S_DLL_FILE, \
      L"dosya", \
      L"file") \
    X(S_DLL_SHARING, \
      L"%ls paylaşım ihlali", \
      L"%ls sharing violation") \
    X(S_DLL_OPEN_FAILED, \
      L"açılamadı", \
      L"not opened") \
    X(S_DLL_NAME_CHANGED, \
      L"eşlenen ad değişti", \
      L"mapped name changed") \
    X(S_DLL_NAME_MISMATCH, \
      L"ad eşleşmedi (bağlantı ya da birim)", \
      L"name mismatch (link or volume)") \
    X(S_DLL_LOG_NO_USN, \
      L"uyarı: DLL doğrulanamadı: %ls (seviye %d: USN kaydı yok)\n", \
      L"warning: DLL not verified: %ls (level %d: no USN record)\n") \
    X(S_DLL_LOG_CHANGED, \
      L"uyarı: DLL doğrulanamadı: %ls (seviye %d, USN nedeni 0x%08lx, yüklemeye göre %lld ms)\n", \
      L"warning: DLL not verified: %ls (level %d, USN reason 0x%08lx, %lld ms from load)\n") \
    X(S_DLL_LOG_NOT_HELD, \
      L"uyarı: DLL tutulamadı: %ls (%ls paylaşım ihlali)\n", \
      L"warning: could not hold the DLL: %ls (%ls sharing violation)\n")

/* etw.c */
#define LANG_ETW(X) \
    X(S_ETW_NO_AUDIT, \
      L"uyarı: süreç erişim izleme açılamadı; enjeksiyon tespiti kapalı\n", \
      L"warning: could not enable process access monitoring; injection detection is off\n")

/* autostart.h */
#define LANG_AUTOSTART(X) \
    X(S_AUTOSTART_TITLE, \
      L"Windows açılınca başlat", \
      L"Start with Windows") \
    X(S_AUTOSTART_UNSAFE, \
      L"TokenWatch yalnızca yöneticilerin yazabildiği bir klasördeyse Windows açılınca başlatılabilir, örneğin C:\\Program Files\\TokenWatch. Başka bir klasörde herhangi bir program exe'yi değiştirip bir sonraki oturum açılışında yönetici yetkisi alabilir.", \
      L"TokenWatch can start with Windows only from a folder that only administrators can write, such as C:\\Program Files\\TokenWatch. In any other folder, any program could replace the exe and get administrator rights at the next logon.")

/* Window: shared texts, menu and errors (ui.c) */
#define LANG_SHELL(X) \
    X(S_TAB_STATUS, L"Durum", L"Status") \
    X(S_TAB_ALERTS, L"Uyarılar", L"Alerts") \
    X(S_TAB_HISTORY, L"Güvenlik Geçmişi", L"Security History") \
    X(S_TAB_RULES, L"İzin ve Filtreler", L"Allow and Filters") \
    X(S_TAB_ABOUT, L"Hakkında", L"About") \
    X(S_UI_UNKNOWN, L"bilinmiyor", L"unknown") \
    X(S_UI_ON, L"Açık", L"On") \
    X(S_UI_OFF, L"Kapalı", L"Off") \
    X(S_UI_OK, L"Tamam", L"OK") \
    X(S_UI_REMOVE, L"Kaldır", L"Remove") \
    X(S_COL_TIME, L"Zaman", L"Time") \
    X(S_COL_SEVERITY, L"Önem", L"Severity") \
    X(S_COL_WHAT, L"Ne oldu", L"What happened") \
    X(S_COL_PROGRAM, L"Program", L"Program") \
    X(S_COL_ACTION, L"Eylem", L"Action") \
    X(S_COL_RULE, L"Kural", L"Rule") \
    X(S_COL_FILE, L"Dosya", L"File") \
    X(S_ERR_NOT_SAVED, L"Ayar kaydedilemedi", L"Could not save the setting") \
    X(S_ERR_INI_ANSI, \
      L"rules.ini eski biçimde (ANSI). Türkçe karakterli yol yazılamıyor; dosyayı UTF-16 olarak kaydedin.", \
      L"rules.ini is in the old format (ANSI). A path with non-ASCII letters cannot be written; save the file as UTF-16.") \
    X(S_ERR_NO_RULE, L"Kural bulunamadı.", L"Rule not found.") \
    X(S_ERR_ALLOW_FULL, L"Bu kural için izin listesi dolu.", L"The allow list of this rule is full.") \
    X(S_ERR_LIST_LONG, \
      L"rules.ini'deki liste çok uzun; dosyayı elle düzenleyin.", \
      L"The list in rules.ini is too long; edit the file by hand.") \
    X(S_ERR_BAD_PATH, \
      L"Geçersiz yol: tam bir dosya yolu olmalı ve % işareti içermemeli.", \
      L"Invalid path: it must be a full file path with no % in it.") \
    X(S_ERR_INI_CODE, L"rules.ini yazılamadı (hata %lu).", L"Could not write rules.ini (error %lu).") \
    X(S_ERR_INI, L"rules.ini yazılamadı.", L"Could not write rules.ini.")

/* Status page (ui_status.c) */
#define LANG_STATUS_PAGE(X) \
    X(S_ST_RESTRICTED, \
      L"Süreç erişimi izleme açılamadı: başka programların tarayıcı belleğine erişimi görülmez.", \
      L"Process access monitoring could not start: other programs' access to browser memory is not seen.") \
    X(S_ST_UNKNOWN_PROGRAM, L"Bilinmeyen program", L"Unknown program") \
    X(S_ST_ROW, L"%ls, %ls verisini %ls", L"%ls, %ls data: %ls") \
    X(S_ST_ROW_ACC, L"%ls, %ls. Gör", L"%ls, %ls. View") \
    X(S_ST_VIEW, L"Gör", L"View") \
    X(S_ST_MORE, L"+%d uyarı daha", L"+%d more") \
    X(S_ST_VIEW_N, L"%d uyarıyı gör", L"View %d") \
    X(S_ST_UNREAD, L"Okunmamış uyarılar", L"Unread alerts") \
    X(S_ST_MONITORING, L"İzleme", L"Monitoring") \
    X(S_ST_PROCESS, L"Süreç erişimi izleme", L"Process access monitoring") \
    X(S_ST_PROCESS_SUB, \
      L"Başka programların tarayıcı belleğine erişimini görür", \
      L"Sees other programs' access to browser memory") \
    X(S_ST_LOST, L"Kaybolan olay", L"Lost events") \
    X(S_ST_LOST_SUB, \
      L"Yoğunlukta Windows'un düşürdüğü olaylar", \
      L"Events Windows dropped under load") \
    X(S_ST_DECOY, L"Tuzak dosyası", L"Decoy files") \
    X(S_ST_DECOY_SUB, \
      L"Okunduğunda her zaman uyarı veren sahte kimlik dosyaları", \
      L"Fake credential files that always alert when read") \
    X(S_ST_AUTOSTART_SUB, \
      L"Oturum açılınca tepside başlar; exe yalnızca yöneticinin yazabildiği klasörde olmalı", \
      L"Starts in the tray at logon; the exe must be in a folder only administrators can write") \
    X(S_ST_LANG_SUB, \
      L"Pencerenin, bildirimlerin ve yeni uyarıların dili", \
      L"For the window, notifications and new alerts") \
    X(S_ST_INSTALL, L"Kur", L"Install") \
    X(S_ST_TURN_ON, L"Aç", L"Turn on") \
    X(S_ST_TURN_OFF, L"Kapat", L"Turn off") \
    X(S_ST_DECOYS, L"Tuzaklar", L"Decoys") \
    X(S_ST_DECOYS_NOT_REMOVED, \
      L"Tuzaklar kaldırılamadı. Ayrıntı Hakkında sayfasındaki tanılama kaydında.", \
      L"Could not remove the decoys. Details are in the diagnostics log on the About page.") \
    X(S_ST_DECOYS_NOT_INSTALLED, \
      L"Tuzaklar kurulamadı. Ayrıntı Hakkında sayfasındaki tanılama kaydında.", \
      L"Could not install the decoys. Details are in the diagnostics log on the About page.") \
    X(S_ST_DECOYS_INSTALLED, \
      L"%d tuzak dosyası kuruldu. Bunlara dokunan her program YÜKSEK uyarı verir. Kurulu olan uygulamaların klasörlerine tuzak konmadı.", \
      L"Decoy files installed: %d. Every program that touches them raises a HIGH alert. No decoys were put in the folders of installed apps.") \
    X(S_ST_TASK_FAILED, \
      L"Görev Zamanlayıcı görevi %ls (0x%08lX).", \
      L"The Task Scheduler task %ls (0x%08lX).")

/* Alerts page and its allow dialog (ui_alerts.c) */
#define LANG_ALERTS_PAGE(X) \
    X(S_AL_DETAILS, L"Ayrıntı", L"Details") \
    X(S_AL_OPEN, L"Dosya konumunu aç", L"Open file location") \
    X(S_AL_ALLOW, L"Bu programa izin ver…", L"Allow this program…") \
    X(S_AL_ALLOW_DLL, L"Bu DLL'e izin ver…", L"Allow this DLL…") \
    X(S_AL_READ, L"Okundu", L"Mark as read") \
    X(S_AL_NOT_VERIFIED, L"doğrulanamadı", L"not verified") \
    X(S_AL_UNSIGNED, L"imzasız", L"unsigned") \
    X(S_AL_SIGNER, L"imzacı %ls", L"signed by %ls") \
    X(S_AL_SIGNER_UNKNOWN, L"imzacı bilinmiyor", L"signer unknown") \
    X(S_AL_PROGRAM_UNKNOWN, L"Program: bilinmiyor\r\n", L"Program: unknown\r\n") \
    X(S_AL_PROGRAM_SIG, \
      L"Program: %ls\r\nPID: %lu\r\nİmza: %ls\r\n", \
      L"Program: %ls\r\nPID: %lu\r\nSignature: %ls\r\n") \
    X(S_AL_PROGRAM, L"Program: %ls\r\nPID: %lu\r\n", L"Program: %ls\r\nPID: %lu\r\n") \
    X(S_AL_TARGET, L"Dosya/hedef: %ls\r\n", L"File/target: %ls\r\n") \
    X(S_AL_OWN_NOTICE, \
      L"TokenWatch'ın kendi uyarısı: %ls\r\n\r\nNeden: %ls\r\n", \
      L"TokenWatch's own alert: %ls\r\n\r\nReason: %ls\r\n") \
    X(S_AL_DLL_SIG, L"DLL imzası: %ls\r\n", L"DLL signature: %ls\r\n") \
    X(S_AL_WHY, L"Neden: %ls\r\n", L"Reason: %ls\r\n") \
    X(S_AL_USE_PHONE, \
      L"\r\nBu adımları mümkünse telefondan yapın: zararlı hâlâ çalışıyor olabilir.\r\n", \
      L"\r\nDo these steps on your phone if you can: the malware may still be running.\r\n") \
    X(S_AL_UNSIGNED_HINT, \
      L"\r\nİmzasız program: pencereden izin verilemez. Gerçekten gerekiyorsa rules.ini'yi yönetici olarak elle düzenleyin.\r\n", \
      L"\r\nUnsigned program: it cannot be allowed from the window. If you really need it, edit rules.ini by hand as administrator.\r\n") \
    X(S_AL_CONFIRM_TITLE, L"İzin ver?", L"Allow?") \
    X(S_AL_CONFIRM_YES, L"İzin ver", L"Allow") \
    X(S_AL_CONFIRM_NO, L"Vazgeç", L"Cancel") \
    X(S_AL_LABEL_APP, L"İzin verilecek program:", L"Program to allow:") \
    X(S_AL_LABEL_DLL, L"İzin verilecek DLL:", L"DLL to allow:") \
    X(S_AL_LABEL_DLLS, \
      L"İzin verilecek DLL'ler (%d, aynı programdan):", \
      L"DLLs to allow (%d, from the same program):") \
    X(S_AL_CONFIRM_DLLS, \
      L"Seçili DLL'in imzası: %ls\n\nBu DLL'ler yalnızca şu anki içerikleriyle %ls için sessize alınır. Biri değişirse yine uyarı gelir.\n\nBu dosyaları tanımıyorsanız izin vermeyin.", \
      L"Signature of the selected DLL: %ls\n\nThese DLLs are silenced only with their current content, for %ls. If one changes, it alerts again.\n\nIf you do not know these files, do not allow them.") \
    X(S_AL_CONFIRM_DLL, \
      L"İmza: %ls\nSHA-256: %ls\n\nBu DLL yalnızca bu içerikle %ls için sessize alınır. Dosya değişirse yine uyarı gelir.\n\nBu dosyayı tanımıyorsanız izin vermeyin.", \
      L"Signature: %ls\nSHA-256: %ls\n\nThis DLL is silenced only with this content, for %ls. If the file changes, it alerts again.\n\nIf you do not know this file, do not allow it.") \
    X(S_AL_CONFIRM_APP, \
      L"İmza: %ls\n\nBu program sadece %ls dosyalarına ve süreçlerine erişebilecek. Diğer uygulamalara dokunursa yine uyarı gelir.\n\nBu programı ya da imzalayanı tanımıyorsanız izin vermeyin.", \
      L"Signature: %ls\n\nThis program will have access only to the files and processes of %ls. If it touches other apps, it alerts again.\n\nIf you do not know this program or its signer, do not allow it.") \
    X(S_AL_TRUST_SIGNER, \
      L"Ayrıca bu imzalayana güven: %ls (imzaladığı her DLL %ls için sessize alınır, güncellemeler dahil)", \
      L"Also trust this signer: %ls (every DLL it signs is silenced for %ls, updates included)") \
    X(S_AL_NOT_ALLOWED, L"İzin verilemedi", L"Could not allow") \
    X(S_AL_SOME_NOT_ALLOWED, L"Bazılarına izin verilmedi", L"Some were not allowed") \
    X(S_AL_SOME_CHANGED, \
      L"Bir ya da daha fazla dosya uyarıdan sonra değişti ya da okunamadı; onlara izin verilmedi.", \
      L"One or more files changed after the alert or could not be read; they were not allowed.") \
    X(S_AL_OPEN_FAILED, L"Dosya konumu açılamadı", L"Could not open the file location")

/* History page (ui_history.c) */
#define LANG_HISTORY_PAGE(X) \
    X(S_HI_NOTE, L"Ayrıntı için satıra çift tıklayın.", L"Double-click a row for details.") \
    X(S_HI_ALL, L"Tümü", L"All") \
    X(S_HI_HIGH, L"Sadece YÜKSEK", L"HIGH only") \
    X(S_HI_WEEK, L"Son 7 gün", L"Last 7 days") \
    X(S_HI_LINE, L"%ls: %ls\r\nKural: %ls\r\n", L"%ls: %ls\r\nRule: %ls\r\n") \
    X(S_HI_DETAIL_TITLE, L"Olay ayrıntısı", L"Event details")

/* Allow and filter page (ui_rules.c) */
#define LANG_RULES_PAGE(X) \
    X(S_RU_ALLOWED, L"İzin verdiğiniz programlar", L"Programs you allowed") \
    X(S_RU_PROTECTED, L"Korunan uygulamalar", L"Protected apps") \
    X(S_RU_ADVANCED, L"Gelişmiş", L"Advanced") \
    X(S_RU_NOT_INSTALLED, L"Kurulu değil", L"Not installed") \
    X(S_RU_RAW, L"Ham disk erişimini kaydet", L"Log raw disk access") \
    X(S_RU_RAW_SUB, \
      L"Gürültülü: diski doğrudan okuyan her programı kaydeder", \
      L"Noisy: logs every program that reads the disk directly") \
    X(S_RU_ALL_APPS, L"tümü", L"all") \
    X(S_RU_APP, L"Uygulama: %ls", L"App: %ls") \
    X(S_RU_NOT_REMOVED, L"İzin kaldırılamadı", L"Could not remove the permission")

/* About page (ui_about.c) */
#define LANG_ABOUT_PAGE(X) \
    X(S_AB_DESC, \
      L"TokenWatch, tarayıcı ve uygulama kimlik bilgisi dosyalarına yetkisiz erişimi izleyen ve haber veren yerel bir araçtır. Erişimi engellemez.", \
      L"TokenWatch is a local tool that watches for unauthorized access to browser and app credential files and tells you about it. It does not block access.") \
    X(S_AB_PRIVACY, \
      L"Tamamen yerel çalışır: ağ kodu, sunucu ve telemetri yoktur. Kayıtlar yalnızca %ProgramData%\\TokenWatch klasöründe tutulur.", \
      L"It runs entirely locally: no network code, no server, no telemetry. Logs are kept only in the %ProgramData%\\TokenWatch folder.") \
    X(S_AB_NO_LOG, L"Henüz kayıt yok.", L"No log yet.") \
    X(S_AB_VERSION, L"Sürüm %ls", L"Version %ls") \
    X(S_AB_LICENSE, L"Lisans: MIT", L"License: MIT") \
    X(S_AB_SOURCE, L"Kaynak kod", L"Source code") \
    X(S_AB_LOG, \
      L"Tanılama kaydı (hata bildirirken kopyalayın)", \
      L"Diagnostics log (copy when reporting a bug)") \
    X(S_AB_COPY, L"Kopyala", L"Copy")

#define LANG_STRINGS(X) \
    LANG_SEVERITY(X)    \
    LANG_ACTIONS(X)     \
    LANG_REASONS(X)     \
    LANG_UI(X)          \
    LANG_RULE_NAMES(X)  \
    LANG_GUIDES(X)      \
    LANG_INI(X)         \
    LANG_ALERT(X)       \
    LANG_DECOY(X)       \
    LANG_STATUS(X)      \
    LANG_PATHS(X)       \
    LANG_MAIN(X) \
    LANG_PROC(X) \
    LANG_PROCGUARD(X) \
    LANG_DLLCHECK(X) \
    LANG_ETW(X) \
    LANG_AUTOSTART(X) \
    LANG_SHELL(X) \
    LANG_STATUS_PAGE(X) \
    LANG_ALERTS_PAGE(X) \
    LANG_HISTORY_PAGE(X) \
    LANG_RULES_PAGE(X) \
    LANG_ABOUT_PAGE(X)

#define LANG_ID(id, tr, en) id,
typedef enum {
    LANG_SEVERITY(LANG_ID)

    S_ACT_FIRST,
    S_ACT_REWIND_ = S_ACT_FIRST - 1, /* the first row takes the value S_ACT_FIRST */
    LANG_ACTIONS(LANG_ID)
    S_ACT_END_,
    S_ACT_LAST = S_ACT_END_ - 1,

    S_WHY_FIRST,
    S_WHY_REWIND_ = S_WHY_FIRST - 1,
    LANG_REASONS(LANG_ID)
    S_WHY_END_,
    S_WHY_LAST = S_WHY_END_ - 1,

    LANG_UI(LANG_ID)
    LANG_RULE_NAMES(LANG_ID)
    LANG_GUIDES(LANG_ID)
    LANG_INI(LANG_ID)
    LANG_ALERT(LANG_ID)
    LANG_DECOY(LANG_ID)
    LANG_STATUS(LANG_ID)
    LANG_PATHS(LANG_ID)
    LANG_MAIN(LANG_ID)
    LANG_PROC(LANG_ID)
    LANG_PROCGUARD(LANG_ID)
    LANG_DLLCHECK(LANG_ID)
    LANG_ETW(LANG_ID)
    LANG_AUTOSTART(LANG_ID)
    LANG_SHELL(LANG_ID)
    LANG_STATUS_PAGE(LANG_ID)
    LANG_ALERTS_PAGE(LANG_ID)
    LANG_HISTORY_PAGE(LANG_ID)
    LANG_RULES_PAGE(LANG_ID)
    LANG_ABOUT_PAGE(LANG_ID)
    S_COUNT
} str_id;
#undef LANG_ID

/* LANG_UNSET looks up as Turkish. Set from the UI thread only. */
void lang_set(tw_lang l);
tw_lang lang_get(void);
/* The string in the current language. Never NULL; L"?" for an id out of range. */
const wchar_t *T(str_id id);
/* TRUE if text is the Turkish or the English string of id (an alert keeps the language it was
   raised in). FALSE for NULL text or an id out of range. */
BOOL lang_is(const wchar_t *text, str_id id);
/* "tr" / "en" in any case, else LANG_UNSET. */
tw_lang lang_parse(const wchar_t *s);
const wchar_t *lang_code(tw_lang l);
/* The default for a Windows UI language. */
tw_lang lang_from_ui(LANGID id);
/* For tests. */
const wchar_t *lang_text(tw_lang l, str_id id);

#endif
