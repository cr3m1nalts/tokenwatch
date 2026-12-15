# Güvenlik / Security

[Türkçe](#türkçe) | [English](#english)

## Türkçe

### Açık bildirme

TokenWatch'ı atlatan bir yöntem ya da bir güvenlik açığı bulduysanız lütfen herkese açık bir issue açmayın. GitHub'ın özel bildirim yolunu kullanın: depo sayfasında **Security** sekmesi, ardından **Report a vulnerability** (GitHub Security Advisories).

Bildiriminize şunları ekleyin:

- TokenWatch sürümü (`Hakkında` sayfası) ve Windows sürümü.
- Adım adım nasıl yeniden üretileceği.
- Beklenen ve gerçekleşen davranış (ör. "uyarı gelmedi").

Kayıt paylaşırsanız dosya yollarındaki kullanıcı adınızı silebilirsiniz. Gerçek token, şifre ya da çerez göndermeyin.

### Desteklenen sürüm

Yalnızca en son yayınlanan sürüm (Releases sayfasındaki "Latest") desteklenir. Düzeltmeler yeni sürümle gelir.

### Kapsam

Kapsamda:

- Yönetici yetkisi olmayan bir programın, korunan dosyaları ya da süreçleri uyarı üretmeden okuyabildiği yöntemler.
- Yönetici olmayan bir kullanıcının TokenWatch'ı durdurabildiği, ayarlarını ya da tuzak listesini değiştirebildiği yollar.
- Uyarı penceresinde ya da kayıtlarda sahte veya yanıltıcı metin gösterme.

Kapsam dışında:

- Yönetici yetkisi almış zararlı. Bu yetkiyle TokenWatch kapatılabilir; buna karşı bir koruma yoktur.
- README'deki "Bilinen sınırlar" bölümünde yazan durumlar. Bunlardan birine pratik bir çözüm öneriyorsanız yine de bildirebilirsiniz.
- Engelleme yapılmaması. TokenWatch tasarımı gereği yalnızca uyarır.

## English

### Reporting a vulnerability

If you found a way to bypass TokenWatch or a security bug, please do not open a public issue. Use GitHub's private reporting: the **Security** tab on the repository page, then **Report a vulnerability** (GitHub Security Advisories).

Please include:

- TokenWatch version (`Hakkında` page) and Windows version.
- Step-by-step reproduction.
- Expected and actual behavior (for example "no alert").

If you share a log, you may remove your user name from the file paths. Do not send real tokens, passwords or cookies.

### Supported version

Only the latest release ("Latest" on the Releases page) is supported. Fixes come in a new release.

### Scope

In scope:

- Ways for a program without administrator rights to read protected files or processes without an alert.
- Ways for a non-administrator to stop TokenWatch or change its settings or decoy list.
- Showing fake or misleading text in the alert window or the logs.

Out of scope:

- Malware with administrator rights. With these rights TokenWatch can be stopped; there is no protection against this.
- Cases listed under "Known limits" in the README. If you have a practical fix for one, you are still welcome to report it.
- Not blocking. TokenWatch only alerts, by design.
