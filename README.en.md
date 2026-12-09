<div align="center">

<img src="assets/icons/app-256.png" width="128" alt="TokenWatch">

# TokenWatch

**See who touches your cookies, passwords and session files, the moment it happens.**

Watches browser cookies, saved passwords and Discord / Telegram / Steam sessions.<br>
If a program outside the allow list opens one, it alerts you with the process name and file path.

<br>

[![release](https://img.shields.io/github/v/release/OWNER/tokenwatch?label=release&color=0078d4)](https://github.com/OWNER/tokenwatch/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078d4)](#)
[![Downloads](https://img.shields.io/github/downloads/OWNER/tokenwatch/total?logo=github&label=Downloads&color=4c1)](https://github.com/OWNER/tokenwatch/releases)
[![License](https://img.shields.io/badge/License-MIT-f0883e)](LICENSE)
[![stars](https://img.shields.io/github/stars/OWNER/tokenwatch?logo=github&label=stars&color=0078d4)](https://github.com/OWNER/tokenwatch/stargazers)
<br>
[![C](https://img.shields.io/badge/C-C11-a8b9cc?logo=c&logoColor=white)](#)
[![GUI](https://img.shields.io/badge/GUI-Win32%20%2B%20Direct2D-black)](#)
[![ETW](https://img.shields.io/badge/Monitoring-ETW-555)](#)

<br>

[Türkçe](README.md) | **English**

</div>

---

## Known limits

TokenWatch is a user-level tool that watches file and process access. It does not replace an antivirus. It does not catch:

- **A program that starts the browser itself and injects code into it.** A program that starts the browser gets full access to it, and this does not create a separate "process open" event. If the program uses that access to inject code, the reads come from the browser itself.
- **A DLL that hides itself inside a program.** A DLL loaded into a program can unmap itself after loading and map a signed Windows DLL in its place. By then its code has already run, and TokenWatch's DLL check may not notice.
- **Code added to Discord's own files.** If a program changes Discord's `index.js` or `app.asar`, the signed Discord.exe itself reads and sends the token. This is the most common method of Discord token stealers.
