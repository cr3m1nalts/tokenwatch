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
    X(S_ACT_DLL_UNVERIFIED, L"DLL doğrulanamadı", L"DLL not verified")

/* Alert reasons: English never longer than Turkish (DECISION_WHY_CCH). */
#define LANG_REASONS(X) \
    X(S_WHY_OTHER_OPENER, \
      L"açan başka süreç: %ls pid %lu, %llu ms önce; okuma bayrakları 0x%lX", \
      L"opened by another: %ls pid %lu, %llu ms ago; read flags 0x%lX") \
    X(S_WHY_MAP, L"eşleme", L"map") \
    X(S_WHY_HOLD, L"tutma", L"hold") \
    X(S_WHY_NO_PATH, L"yol yok", L"no path") \
    X(S_WHY_WRITE_ACL, L"yazma izni", L"write ACL") \
    X(S_WHY_SIGNATURE, L"imza", L"sig.") \
    X(S_WHY_CLEANED_UP, \
      L" (süreç kapandı, dosya silindi; exe imzalı)", \
      L" (process exited, file deleted; exe signed)")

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

/* Later groups: one macro per source file. */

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
    LANG_PATHS(X)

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
