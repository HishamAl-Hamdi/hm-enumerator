# 🔍 HM-Enumerator v2.2

<div align="center">

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Security](https://img.shields.io/badge/Type-Offensive%20Security-red?style=for-the-badge)
![Version](https://img.shields.io/badge/Version-2.2-brightgreen?style=for-the-badge)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?style=for-the-badge&logo=kalilinux)

```
██╗░░██╗███╗░░░███╗███████╗███╗░░██╗
██║░░██║████╗░████║██╔════╝████╗░██║
███████║██╔████╔██║█████╗░░██╔██╗██║
██╔══██║██║╚██╔╝██║██╔══╝░░██║╚████║
██║░░██║██║░╚═╝░██║███████╗██║░╚███║
╚═╝░░╚═╝╚═╝░░░░░╚═╝╚══════╝╚═╝░░╚══╝
```

*Advanced web login form enumeration & vulnerability assessment tool*

</div>

---

## 🧠 What is HM-Enumerator?

**HM-Enumerator** is a powerful offensive security tool designed for **authorized penetration testing** of web login forms. It performs automated:

- 🔍 **Username & Email Enumeration** — Detect valid accounts via response-difference analysis
- 🔑 **Credential Brute-Forcing** — Test discovered accounts against a password list
- 🛡️ **Vulnerability Scanning** — Detect SQLi, XSS, and enumeration weaknesses
- 📝 **HTML Report Generation** — Full timestamped scan reports

---

## ⚡ Features

| Feature | Description |
|---------|-------------|
| 🎨 **Colored Terminal UI** | Kali Linux-style color-coded output |
| 🔐 **CSRF Token Handling** | Auto-detects and includes CSRF tokens |
| 🧵 **Multi-threaded** | Concurrent password testing with `ThreadPoolExecutor` |
| 🛡️ **SQLi Detection** | Tests for SQL injection via error-pattern matching |
| 💉 **XSS Detection** | Tests for reflected XSS in login forms |
| 📊 **HTML Reports** | Detailed scan reports saved in `reports/` |
| 📋 **Detailed Logging** | Full logs saved in `logs/` with UTC timestamps |
| 🔄 **Auto Field Detection** | Automatically detects username/email/password fields |

---

## 📦 Installation

```bash
git clone https://github.com/HishamAl-Hamdi/HM-Enumerator.git
cd HM-Enumerator
pip install requests beautifulsoup4
```

---

## 🚀 Usage

```bash
# Basic enumeration (Mode 1: Scan + Enumerate + Brute-force)
python HMENv2.2.py

# The tool will prompt for:
# - Target URL (login page)
# - Email/username wordlist file
# - Password wordlist file
# - Optional: custom field names
```

### Modes Available

| Mode | Description |
|------|-------------|
| **Mode 1** | Full scan → enumerate valid accounts → brute-force passwords |
| **Mode 2** | Direct brute-force with known username/email |
| **Mode 3** | Vulnerability scan only |

---

## 📁 Project Structure

```
HM-Enumerator/
├── HMENv2.2.py        # Main script (v2.2)
├── emails.txt          # Sample email wordlist
├── usernames.txt       # Sample username wordlist
├── passwords.txt       # Sample password wordlist
├── logs/               # Auto-generated scan logs
├── reports/            # Auto-generated HTML reports
└── Versions/           # Previous versions archive
```

---

## 📊 Vulnerability Detection

The scanner tests for:
- **SQL Injection** — Common SQL error patterns
- **XSS (Reflected)** — Payload reflection in response
- **Username Enumeration** — Response-body difference analysis
- **Email Enumeration** — Response-body difference analysis
- **CSRF Protection** — Presence/absence detection

---

## ⚠️ Legal Disclaimer

> **HM-Enumerator is for authorized testing only.** Only use this tool on systems you own or have explicit written permission to test. Unauthorized use is illegal and unethical. The author bears no responsibility for misuse.

---

## 👨‍💻 Author

**Hisham Al-Hamdi** — Cybersecurity Researcher & Bug Bounty Hunter  
[![GitHub](https://img.shields.io/badge/GitHub-HishamAl--Hamdi-black?style=flat-square&logo=github)](https://github.com/HishamAl-Hamdi)
