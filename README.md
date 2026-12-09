<div align="center">

<img src="assets/icons/app-256.png" width="128" alt="TokenWatch">

# TokenWatch

**Çerezlerine, şifrelerine ve oturum dosyalarına kim dokunuyor, anında gör.**

Tarayıcı çerezlerini, kayıtlı şifreleri ve Discord / Telegram / Steam oturumlarını izler.<br>
İzin listesinde olmayan bir program bu dosyaları açarsa süreç adı ve dosya yoluyla uyarır.

<br>

[![release](https://img.shields.io/github/v/release/OWNER/tokenwatch?label=release&color=0078d4)](https://github.com/OWNER/tokenwatch/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078d4)](#)
[![Downloads](https://img.shields.io/github/downloads/OWNER/tokenwatch/total?logo=github&label=Downloads&color=4c1)](https://github.com/OWNER/tokenwatch/releases)
[![License](https://img.shields.io/badge/License-MIT-f0883e)](LICENSE)
[![stars](https://img.shields.io/github/stars/OWNER/tokenwatch?logo=github&label=stars&color=0078d4)](https://github.com/OWNER/tokenwatch/stargazers)
<br>
[![C](https://img.shields.io/badge/C-C11-a8b9cc?logo=c&logoColor=white)](#)
[![GUI](https://img.shields.io/badge/GUI-Win32%20%2B%20Direct2D-black)](#)
[![ETW](https://img.shields.io/badge/İzleme-ETW-555)](#)

<br>

**Türkçe** | [English](README.en.md)

</div>

---

## Bilinen sınırlar

TokenWatch dosya ve süreç erişimini izleyen, kullanıcı düzeyinde bir araçtır. Antivirüsün yerini tutmaz. Şunları yakalamaz:

- **Tarayıcıyı kendisi başlatıp içine kod sokan program.** Bir program tarayıcıyı kendisi başlatırsa ona tam erişim alır ve bu ayrı bir "süreç açma" olayı üretmez. Program bu erişimle tarayıcının içine kod sokarsa, çerezleri okuyan tarayıcının kendisi görünür.
- **Bir programın içinde kendini gizleyen DLL.** Bir programa yüklenen DLL, yüklendikten sonra kendini bellekten kaldırıp yerine imzalı bir Windows DLL'i koyabilir. O noktada kod zaten çalışmıştır ve TokenWatch'ın DLL kontrolü bunu fark etmeyebilir.
- **Discord'un kendi dosyalarına eklenen kod.** Zararlı program Discord'un `index.js` veya `app.asar` dosyasını değiştirirse, tokeni imzalı Discord.exe'nin kendisi okur ve gönderir. Bu, Discord token çalan programların en sık kullandığı yöntemdir.
