<div align="center">

<img src="assets/icons/app-256.png" width="128" alt="TokenWatch">

# TokenWatch

**Çerezlerine, şifrelerine ve oturum dosyalarına kim dokunuyor, anında gör.**

Tarayıcı çerezlerini, kayıtlı şifreleri ve Discord / Telegram / Steam oturumlarını izler.<br>
İzin listesinde olmayan bir program bu dosyaları açarsa süreç adı ve dosya yoluyla uyarır.

<br>

[![release](https://img.shields.io/github/v/release/cr3m1nalts/tokenwatch?label=release&color=0078d4)](https://github.com/cr3m1nalts/tokenwatch/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078d4)](#)
[![Downloads](https://img.shields.io/github/downloads/cr3m1nalts/tokenwatch/total?logo=github&label=Downloads&color=4c1)](https://github.com/cr3m1nalts/tokenwatch/releases)
[![License](https://img.shields.io/badge/License-MIT-f0883e)](LICENSE)
[![stars](https://img.shields.io/github/stars/cr3m1nalts/tokenwatch?logo=github&label=stars&color=0078d4)](https://github.com/cr3m1nalts/tokenwatch/stargazers)
<br>
[![C](https://img.shields.io/badge/C-C11-a8b9cc?logo=c&logoColor=white)](#)
[![GUI](https://img.shields.io/badge/GUI-Win32%20%2B%20Direct2D-black)](#)
[![ETW](https://img.shields.io/badge/İzleme-ETW-555)](#)

<br>

[English](README.md) | **Türkçe**

<br>

<img src="assets/demo.gif" width="800" alt="Tuzak bir cüzdan dosyasını okuyan test programı için TokenWatch bildirimi ve Uyarılar penceresi">

</div>

---

## Ne yapar, ne yapmaz

TokenWatch, bilgi çalan programları (stealer) fark etmeniz için yapılmış küçük bir Windows aracıdır.

**Yapar:**

- Chrome, Edge, Brave ve Firefox'un çerez ve şifre dosyalarını, Discord, Telegram ve Steam oturum dosyalarını izler. Yalnızca bilgisayarda kurulu olan uygulamalar izlenir.
- İzin listesinde olmayan bir program bu dosyaları açar veya okursa uyarır.
- Başka bir programın bu uygulamaların belleğini okumasını, içlerine kod sokmaya çalışmasını ve tarayıcıyı hata ayıklama portuyla başlatmasını fark eder.
- Bu uygulamaların yüklediği şüpheli DLL'leri (imzasız ya da imzası doğrulanamayan) bildirir.
- İsterseniz sahte kimlik dosyaları (tuzak) kurar. Tuzağa dokunan her program uyarı üretir.

**Yapmaz:**

- **Engellemez.** Okumayı durdurmaz, programı kapatmaz, hiçbir şeyi silmez. Sadece haber verir.
- Uyarı olaydan sonra gelir. Windows olayları TokenWatch'a genellikle bir saniyeden kısa sürede ulaşır. Uyarıyı gördüğünüzde veri çoktan okunmuş olabilir.
- Antivirüsün yerini tutmaz. Zararlı programı bulmaz, temizlemez.
- İnternete bağlanmaz, hiçbir veri göndermez. Ayrıntı: [PRIVACY.md](PRIVACY.md).

## Kurulum

1. [Releases](https://github.com/cr3m1nalts/tokenwatch/releases/latest) sayfasından `tokenwatch.exe` ve `SHA256SUMS` dosyalarını indirin.
2. Dosyanın değişmediğini doğrulayın. İndirdiğiniz klasörde PowerShell açıp şunu çalıştırın:

   ```powershell
   Get-FileHash .\tokenwatch.exe -Algorithm SHA256
   ```

   Ya da Komut İstemi'nde:

   ```cmd
   certutil -hashfile tokenwatch.exe SHA256
   ```

   Çıkan değer `SHA256SUMS` içindeki değerle aynı olmalıdır (büyük/küçük harf fark etmez). Aynı değilse dosyayı çalıştırmayın.

   Bu kontrol yalnızca dosyanın sürüm sayfasındakiyle aynı olduğunu gösterir. Dosyanın bu depodaki koddan GitHub Actions'ta derlendiğini de doğrulamak için [GitHub CLI](https://cli.github.com/) ile şunu çalıştırın:

   ```powershell
   gh attestation verify .\tokenwatch.exe -R cr3m1nalts/tokenwatch
   ```

   Çıktıda `Verification succeeded!` görünmelidir. Görünmüyorsa dosyayı çalıştırmayın.
3. `tokenwatch.exe` dosyasını yalnızca yöneticilerin yazabildiği bir klasöre taşıyın, örneğin `C:\Program Files\TokenWatch\`. Program yönetici yetkisiyle çalışır. İndirilenler gibi herkesin yazabildiği bir klasörde başka bir program onu değiştirebilir.
4. Çalıştırın. Windows yönetici izni sorar; bu beklenen bir durumdur. TokenWatch, dosya ve süreç erişimini Windows'un çekirdek olaylarından (ETW) okur ve bu olaylar yalnızca yöneticiye açıktır.

Exe kod imzalı değildir. Windows "Windows kişisel bilgisayarınızı korudu" (SmartScreen) ekranını gösterebilir. Özeti doğruladıysanız "Ek bilgi" ve ardından "Yine de çalıştır" seçin.

Bazı antivirüsler (örneğin Norton) yeni ve imzasız bir exe'yi yanlışlıkla zararlı sayıp silebilir. Yukarıdaki `gh attestation verify` başarılıysa dosya, GitHub'ın bu depodaki koddan derlediği dosyadır. Bu durumu antivirüsünüzün "yanlış tespit bildir" seçeneğiyle bildirebilirsiniz. Antivirüsü kapatmayın; yalnızca doğrulanmış dosya için istisna ekleyin.

TokenWatch kendini başlangıca eklemez. Windows açılınca başlaması için **Durum** sayfasındaki "Windows açılınca başlat" satırında "Aç" düğmesine basın (ya da yönetici terminalinde `.\tokenwatch.exe --autostart-on`; kapatmak için `--autostart-off`). Bu, Görev Zamanlayıcı'ya `TokenWatch` adlı bir görev ekler: yalnızca sizin oturumunuz açılınca, yönetici yetkisiyle ve UAC sormadan, pencere kapalı olarak tepside başlar.

Bu ayar yalnızca exe ve üstündeki her klasör yalnızca yöneticilerin yazabildiği bir yerdeyse (örneğin `C:\Program Files\TokenWatch\`) açılır. Görev o yoldaki dosyayı her oturum açılışında yönetici olarak çalıştırır; İndirilenler gibi herkesin yazabildiği bir klasörde herhangi bir program exe'yi değiştirip yönetici yetkisi alabilirdi. TokenWatch her açılışta bunu yeniden denetler; klasör sonradan herkesin yazabildiği bir hale gelmişse görevi siler ve uyarır. Ayar kapalıyken bilgisayarı her açtığınızda TokenWatch'ı elle başlatın.

## Kullanım

Program başlayınca bildirim alanında (saatin yanında) simgesi görünür. Simgeye tıklayınca pencere açılır. Pencereyi kapatmak izlemeyi durdurmaz. TokenWatch zaten çalışırken exe'yi tekrar açarsanız ikinci bir kopya başlamaz, açık olan pencere gösterilir.

Uygulama Türkçe ve İngilizce konuşur: ilk açılışta sorar; Durum sayfasından değiştirebilirsiniz.

### Sayfalar

- **Durum:** okunmamış uyarılar, süreç erişimi izlemesinin açık olup olmadığı, kaybolan olaylar, tuzak dosyaları (Kur / Kaldır düğmesi) ve Windows açılınca başlatma (Aç / Kapat düğmesi).
- **Uyarılar:** okunmamış YÜKSEK uyarılar. Bir uyarıyı seçince ayrıntı ve ne yapmanız gerektiği görünür. Düğmeler: "Dosya konumunu aç", "Bu programa izin ver…", "Okundu".
- **Güvenlik Geçmişi:** kayda geçen tüm uyarılar, ORTA olanlar dahil. "Sadece YÜKSEK" ve "Son 7 gün" filtreleri vardır. Ayrıntı için satıra çift tıklayın.
- **İzin ve Filtreler:** izin verdiğiniz programlar (Kaldır), korunan uygulamalar (her biri açılıp kapatılabilir) ve "Ham disk erişimini kaydet" ayarı.
- **Hakkında:** sürüm, lisans ve tanılama kaydı. Hata bildirirken bu kaydı "Kopyala" ile kopyalayabilirsiniz.

### YÜKSEK ve ORTA

- **YÜKSEK:** büyük olasılıkla hırsızlık. Balon bildirimi çıkar, tepsi simgesi değişir, uyarı "Uyarılar" sayfasına düşer. Örnekler: izinsiz bir program korunan dosyayı okudu, tuzak dosyası açıldı, korunan dosya taşındı ya da gölge kopyadan açıldı, bir program tarayıcının belleğini okudu ya da içine kod sokmaya çalıştı, tarayıcı hata ayıklama portuyla başlatıldı, korunan uygulamaya şüpheli bir DLL yüklendi.
- **ORTA:** dikkat çekici ama tek başına hırsızlık sayılmaz. Bildirim çıkmadan "Güvenlik Geçmişi"ne yazılır. Örnekler: bir program korunan dosyayı açtı ama okumadı, ham disk açıldı (bu ayar açıksa). TokenWatch'ın kendi izlemesindeki boşluklar (örneğin Windows'un yoğunlukta olay düşürmesi) bunun dışındadır: onlar için dakikada en fazla bir balon çıkar.

### YÜKSEK uyarıda ne yapmalı

1. Programı tanıyor musunuz bakın. "Dosya konumunu aç" programın klasörünü gösterir. Tanıdığınız ve güvendiğiniz bir programsa "Bu programa izin ver…" ile izin verebilirsiniz. İmzasız programlara pencereden izin verilemez.
2. Tanımıyorsanız bu bilgisayardaki tüm oturumları çalınmış sayın. Stealer'lar listelerindeki her şeyi saniyeler içinde toplar; tek bir uyarı hepsinin alındığı anlamına gelir.
3. Sırayla şifre değiştirin ve oturumları kapatın: önce e-posta, sonra tarayıcı hesapları, Discord, Telegram, Steam, Epic ve diğer oyun başlatıcıları. Kripto cüzdanınız varsa fonları yeni bir cüzdana taşıyın. Uyarı ayrıntısında uygulamaya özel adımlar da yazar.
4. Şifreleri mümkünse başka, temiz bir cihazdan değiştirin. Zararlı program hâlâ çalışıyorsa yeni şifreleri de alabilir. Bilgisayarı bir antivirüsle taratın; TokenWatch zararlıyı kaldırmaz.

### Tuzak dosyaları

Tuzaklar, stealer'ların sık aradığı yerlere konan sahte dosyalardır (Exodus, Electrum, Bitcoin, Ethereum ve Atomic cüzdanları, Opera, FileZilla, Epic Games Launcher). Hiçbir meşru program onlara dokunmaz, bu yüzden açılmaları her zaman YÜKSEK uyarıdır. Yalnızca o uygulama kurulu değilse konur ve hiçbir dosyanın üzerine yazmaz.

- Kurmak veya kaldırmak için: **Durum** sayfasındaki "Kur" / "Kaldır" düğmesi.
- Ya da yönetici olarak açılmış bir terminalde:

  ```powershell
  .\tokenwatch.exe --install-decoys
  .\tokenwatch.exe --remove-decoys
  ```

TokenWatch'ı bilgisayardan kaldırmadan önce tuzakları kaldırın ve Windows açılınca başlatmayı kapatın.

### Durdurma

- Tepsi simgesine sağ tıklayıp **Çıkış** seçin.
- Ya da yönetici olarak açılmış bir terminalde: `.\tokenwatch.exe --stop`

Diğer komut satırı seçenekleri: `--version` sürümü tanılama kaydına yazar. `--no-audit` süreç erişimi izlemesi kapalı başlatır (test içindir). `--autostart-on` / `--autostart-off` Windows açılınca başlatmayı açar / kapatır. TokenWatch bir pencere uygulamasıdır; terminale yazmaz, mesajlarını kayıt dosyasına yazar.

### Kayıtlar

Her şey `%ProgramData%\TokenWatch\` klasöründedir. Bu klasörü yalnızca yöneticiler ve SYSTEM okuyabilir.

- `tokenwatch.log`: tanılama kaydı. Başlangıçta 1 MB'ı geçmişse `tokenwatch.log.old` adını alır.
- `events.jsonl`: her uyarı için bir JSON satırı (zaman, önem, eylem, kural, dosya yolu, süreç kimliği, program yolu). Eylem ve neden, uygulamanın o anki dilinde yazılır.
- `rules.ini`: ayarlarınız (aşağıda).
- `decoys.txt`: kurulan tuzak dosyalarının listesi.

## Ayarlar (`rules.ini`)

Pencereden verdiğiniz izinler ve açıp kapattığınız ayarlar `%ProgramData%\TokenWatch\rules.ini` dosyasına yazılır. Dosyayı elle de düzenleyebilirsiniz:

- Not Defteri'ni yönetici olarak açın. Değişiklikler TokenWatch yeniden başlayınca geçerli olur.
- Yollarda yalnızca şu değişkenler kullanılabilir: `%LOCALAPPDATA%`, `%APPDATA%`, `%USERPROFILE%`, `%ProgramData%`, `%ProgramFiles%`, `%ProgramW6432%`, `%ProgramFiles(x86)%`, `%CommonProgramFiles%`, `%CommonProgramFiles(x86)%`, `%SystemRoot%`, `%windir%`. Değerleri ortamdan değil Windows'un bilinen klasörlerinden okunur (ortam değişkenlerini yönetici olmayan biri de değiştirebilir); başka bir değişken içeren yol yüklenmez. Liste değerleri `;` ile ayrılır.
- Yollarda Türkçe harf varsa dosyayı "UTF-16 LE" olarak kaydedin. TokenWatch'ın kendi oluşturduğu dosya zaten bu biçimdedir.
- **Güvenlik:** yönetici olmayan bir kullanıcının yazabildiği `rules.ini` ya da `decoys.txt` yüklenmez. Dosya `rules.ini.guvenilmez` (veya `decoys.txt.guvenilmez`) adıyla kenara alınır ve tanılama kaydına uyarı yazılır.

Yerleşik kural adları: `chrome`, `edge`, `brave`, `firefox`, `discord`, `telegram`, `steam`.

### `[allow <kural>]`: bir kurala izin ekleme

```ini
[allow discord]
; Bu program ya da klasördeki programlar Discord dosyalarına dokunabilir.
; Program geçerli bir imzayla imzalı olmalıdır; imzasız programa burada izin verilmez.
allow=C:\Program Files\BetterTool\tool.exe
; Bu klasörün altındaki programlar, üstteki allow= kapsasa bile kurala ait sayılmaz.
exclude=C:\Program Files\BetterTool\plugins
; Kullanıcının yazabildiği bir izin klasöründeki exe, şu imzalayanla imzalı olmalı.
; İmzalayan adı, pin'deki her parçayı (CN=..., O=...) aynen içermelidir.
pin=CN=Discord Inc., O=Discord Inc.
; Bu firmanın imzaladığı her DLL, kuralın süreçlerinde sessiz kalır (tam ad, birebir).
signer=C=US, S=California, L=San Jose, O=Example Ltd, CN=Example Ltd
```

- `allow=`: tam exe yolu ya da klasör. Yalnızca erişim verir: uygulamanın kendi koruması (süreç, DLL ve hata ayıklama portu denetimi) bu programları kapsamaz.
- `exclude=`: bu klasörlerin altındaki programlar kurala ait sayılmaz (örnek: Steam'in `steamapps` klasöründeki oyunlar).
- `pin=`: yalnızca yönetici olmayanların yazabildiği izin klasörleri için (Discord ve Telegram böyledir). O klasördeki exe'nin imza sertifikasındaki ad, pin'deki her parçayı içermelidir. Pin yoksa geçerli herhangi bir imza yeter. Chrome, Brave, Firefox, Discord, Telegram ve Steam için yerleşik pin vardır.
- `pinned=`: tek bir exe ve imzalayanı, `C:\yol\tool.exe|CN=Example Ltd, O=Example Ltd` biçiminde. "Bu programa izin ver…" düğmesi, yönetici olmayanların yazabildiği klasördeki bir program için bunu yazar. İzin, uygulamanın dosyalarını ve süreçlerini kapsar. Programın imzalayanı değişirse yine uyarı gelir. Burada `%VAR%` kullanılamaz.
- `signer=`: sertifika adı, "Ayrıca bu imzalayana güven" kutusunun yazdığı biçimde, harfi harfine.

### `[dll <kural>]`: tek bir DLL'e izin

```ini
[dll steam]
sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

DLL içeriğine göre izin verir (64 küçük harfli onaltılık karakter). Dosya değişirse yine uyarı gelir. "Bu DLL'e izin ver…" düğmesi bunu yazar.

### `[rule <ad>]`: kendi kuralınız

```ini
[rule myapp]
prefix=%APPDATA%\MyApp\session
leaves=token.dat;cookies.db
allow=%LOCALAPPDATA%\Programs\MyApp
```

`prefix=` korunacak klasör; klasör yoksa kural atlanır. `leaves=` izlenecek dosya adları; boş bırakılırsa ya da `*` yazılırsa klasördeki her dosya izlenir. `allow=`, `exclude=`, `pin=`, `pinned=` ve `signer=` burada da kullanılabilir. Bu bölümün `allow=` satırındaki programlar uygulamanın kendisidir: süreçleri de korunur. En fazla 16 `leaves=` adı (fazlası varsa her dosya izlenir) ve 4 `exclude=` klasörü (fazlası varsa bölümün izinleri uygulanmaz) yazılabilir.

### `[rule-off]`: kural kapatma

```ini
[rule-off]
names=firefox;steam
```

### `[global]`

```ini
[global]
; Her kuralın dosyalarına dokunabilir. İmza denetlenmez: dikkatli kullanın.
allow=D:\Tools\backup.exe
; Ham disk açılışlarını ORTA olarak kaydet. Gürültülüdür, varsayılan kapalı.
raw_disk=1
; Dil: tr ya da en. Seçim yaptığınızda uygulama bunu yazar.
lang=tr
```

İmzasız bir programa izin vermenin tek yolu `[global] allow=` girdisidir ve tüm kurallar için geçerli olur.

## Bilinen sınırlar

TokenWatch sürücü kullanmayan, dosya ve süreç erişimini izleyen bir araçtır. Antivirüsün yerini tutmaz. Şunları yakalamaz:

- **Tarayıcıyı kendisi başlatıp içine kod sokan program.** Bir program tarayıcıyı kendisi başlatırsa ona tam erişim alır ve bu ayrı bir "süreç açma" olayı üretmez. Program bu erişimle tarayıcının içine kod sokarsa, çerezleri okuyan tarayıcının kendisi görünür.
- **Bir programın içinde kendini gizleyen DLL.** Bir programa yüklenen DLL, yüklendikten sonra kendini bellekten kaldırıp yerine imzalı bir Windows DLL'i koyabilir. O noktada kod zaten çalışmıştır ve TokenWatch'ın DLL kontrolü bunu fark etmeyebilir.
- **Discord'un kendi dosyalarına eklenen kod.** Zararlı program Discord'un `index.js` veya `app.asar` dosyasını değiştirirse, tokeni imzalı Discord.exe'nin kendisi okur ve gönderir. Bu, Discord token çalan programların en sık kullandığı yöntemdir. TokenWatch Discord'un dosyalarının bütünlüğünü denetlemez; kendi tokenini okuyan değiştirilmiş Discord, normal Discord gibi görünür. Şüpheleniyorsanız Discord'u kaldırıp yeniden kurun.
- **Tuzak yerleri herkese açıktır.** Kaynak kod açık olduğu için tuzakların nerede olduğu bilinir. Tuzaklara ve korunan dosyalara hiç dokunmayan bir stealer görülmez. Kural almayan tek bir uygulamayı (örneğin yalnızca Epic) hedefleyen dar bir stealer da görülmez.
- **Uyarı gecikmesi.** Windows olayları toplu halde iletir; uyarı genellikle bir saniyeden kısa sürede, bazen daha geç gelir. TokenWatch engellemediği için veri o sırada çoktan okunmuş olur.
- **Yönetici yetkisi almış zararlı.** TokenWatch'ı kapatabilir, ayarlarını değiştirebilir ya da olayları gizleyebilir. Buna karşı bir koruma yoktur.
- **Yeni yazılmış ya da güncellenmiş bir programın ilk çalışması.** Windows, yeni yazılmış bir exe ilk kez çalıştığında exe'nin değişiklik günlüğüne bir kayıt daha ekler. TokenWatch bu durumda dosyanın, sürecin başladığı dosya olduğunu kanıtlayamaz ve imzayı "doğrulanamadı" sayar. Kullanıcının yazabildiği bir klasördeki programın (örneğin güncellemeden sonra Discord) o ilk çalışmasında korunan dosyaları okuması YÜKSEK uyarı verebilir ve uyarıdaki "Bu programa izin ver" düğmesi kapalı olur. Programı kapatıp yeniden açın; ikinci çalışma doğrulanır.
- **Kısa (8.3) adlar.** `LOGIND~1` gibi kısa adlarla yapılan açmalar uzun ada çevrilerek denetlenir, ama bu çeviri saniyede 1000 ile sınırlıdır. Önce bu sınırı dolduran program, aynı saniye içinde korunan dosyaları kısa adlarıyla açarsa yalnızca ORTA "kısa ad seli" bildirimi görülür. Gölge kopyadaki kısa adlar hiç çevrilmez.
- **Gölge kopya ve ham disk.** Gölge kopyadan (VSS) uzun adla yapılan okuma görülür. Ham disk okumasında yalnızca diskin açıldığı görülür, ne okunduğu bilinmez; bu kayıt varsayılan olarak kapalıdır.
- **Bellekten yüklenen DLL.** Dosyadan değil doğrudan bellekten yüklenen kod, DLL yükleme olayı üretmez ve DLL denetimi onu görmez.
- **Geniş süreç erişimi muafiyeti.** `explorer.exe`, `sihost.exe` ve `WmiPrvSE.exe`, tarayıcı ve diğer korunan süreçlere uyarısız erişebilir, çünkü Windows bunları durum bilgisi için sürekli yapar. Önce bu süreçlerden birine kod sokan zararlı, oradan tarayıcıya uyarısız erişebilir. Muafiyet, gerçek kullanım ölçüldükten sonra daraltılacak.
- **Okuma olayı üretmeyen erişimler.** Bir dosyayı yoluyla değil dosya kimliğiyle (`OpenFileById`) açan program, korunan dosya olarak tanınmayabilir. Dosyayı belleğe eşleyip okuyan program, sayfalar zaten önbellekteyse okuma olayı üretmez; bu durumda yalnızca ORTA "açtı" görülür.
- **`OpenProcess` kullanmadan alınan süreç erişimi.** Windows yalnızca `OpenProcess` çağrılarını bildirir. Süreçleri başka bir yoldan dolaşarak ya da korunmayan bir süreçteki hazır bir tarayıcı handle'ını kopyalayarak erişim alan program görülmeyebilir.
- **İş parçacığı üzerinden kod sokma.** TokenWatch süreç açmayı (`OpenProcess`) izler, iş parçacığı açmayı (`OpenThread`) izlemez. Tarayıcının bir iş parçacığını açıp ona kod çalıştırtan (`SetThreadContext`, `QueueUserAPC`) program görülmez.
- **Olay seli.** Çok sayıda dosya ya da klasör açarak TokenWatch'ın izleme tablosunu dolduran veya olay akışını yavaşlatan bir program, korunan bir dosyanın izini kaybettirebilir ya da Windows'a olay düşürtebilir. TokenWatch bunu ORTA "olayları kaçırdı" bildirimiyle bildirir, ama o arada yapılan okumayı değerlendiremez.
- **Discord'un Node hata ayıklama yolları.** TokenWatch tarayıcılarda hata ayıklama portunu denetler. Discord için `--inspect` anahtarları ile `ELECTRON_RUN_AS_NODE` ve `NODE_OPTIONS` ortam değişkenleri denetlenmez.
- **Ayrı yönetici hesabıyla başlatma.** Standart bir hesapta oturum açıp UAC'de başka bir yönetici hesabının şifresini girerseniz TokenWatch, sizin profilinizi değil yönetici hesabının profilini izler ve tuzakları oraya kurar. Bu durumda sizin tarayıcı ve uygulama dosyalarınız izlenmez. TokenWatch'ı oturum açtığınız hesap yöneticiyse kullanın.
- **TokenWatch'tan önce açılmış konsol.** TokenWatch başlamadan önce açılmış bir terminalden, korunan bir uygulamanın klasöründeki (örneğin Steam) bir konsol programını çalıştırırsanız, YÜKSEK "tam erişim isteği" yanlış alarmı görebilirsiniz. Sebebi şu: TokenWatch'tan önce başlamış bir sürecin kimin tarafından başlatıldığı bilinmez, bu yüzden terminalin konsol penceresi programın kendi konsolu olarak tanınamaz. TokenWatch Windows açılınca başlıyorsa bu durum seyrek görülür.
- **Program Files'taki imzalı programlar.** `C:\Program Files` altındaki geçerli imzalı bir program, tarayıcının belleğini uyarı çıkmadan okuyabilir, çünkü birçok meşru araç bunu yapar. Zararlı yazılım böyle bir programı (örneğin `node.exe` ya da `python.exe`) kendi betiğiyle kullanabilir. Bu programların korunan dosyaları okuması yine uyarı verir.
- **Bağlantıyla taşınmış klasörler.** Korunan klasör bir junction ya da sembolik bağlantının arkasındaysa veya AppData yönlendirilmişse TokenWatch gerçek konumu da izler, ama buna yalnızca başlarken bakar. Klasör taşıdıktan sonra TokenWatch'ı yeniden başlatın. Uygulamanın program klasörü bir bağlantının arkasındaysa uygulama kendi dosyalarını okuduğu için uyarı verebilir.
- **Birden fazla açık oturum.** TokenWatch, kendisini başlatan hesabı izler. İkinci bir oturumda başka bir kullanıcı başlatırsa (hızlı kullanıcı değiştirme) bir mesaj gösterir ve o hesabı izlemez.
- **Sonradan takılan sürücüler.** TokenWatch başladıktan sonra takılan ya da harfi değiştirilen bir sürücüdeki (USB, VHD) yollar doğru çözülmeyebilir. Bu durumda TokenWatch'ı yeniden başlatın.

## Kaynaktan derleme

Gerekenler: Visual Studio 2022 (ya da Build Tools) "C++ ile masaüstü geliştirme" iş yükü ve CMake 3.20 veya üstü. Başka bağımlılık yoktur.

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release
```

Exe `build\Release\tokenwatch.exe` konumunda oluşur. Birim testleri ETW olaylarını kullanmaz, sahte olaylarla çalışır.

## Lisans

MIT. Ayrıntı: [LICENSE](LICENSE).
