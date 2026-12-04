<h1 align="center">🛡️ Striker</h1>

<p align="center">
  <strong>OSINT Web Vulnerability Scanner</strong><br>
  Lightweight · Modular · Attack-surface mapping · SQLi / XSS / LFI · DNS · WHOIS · Reverse IP
</p>

<p align="center">
  <img src="https://img.shields.io/badge/status-active-success?style=flat-square" />
  <img src="https://img.shields.io/badge/python-3.7%2B-blue?style=flat-square" />
  <img src="https://img.shields.io/github/license/xPloits3c/Striker?style=flat-square" />
  <img src="https://img.shields.io/github/stars/xPloits3c/Striker?style=social" />
  <img src="https://img.shields.io/github/v/release/xPloits3c/Striker?style=flat-square" />
</p>

<p align="center">
  <img src="https://github.com/user-attachments/assets/c30cefbb-f246-4b0a-8226-cf0832351a9b" width="700" alt="Striker banner" />
</p>

---

**Striker** is a modular, menu-driven reconnaissance and web-vulnerability scanner written in pure Python. It maps a target's attack surface — crawling, DNS, WHOIS, reverse IP, WordPress and WAF fingerprinting — and tests discovered parameters for the most common injection classes, exporting every run to **JSON, CSV and a self-contained HTML report**.

> It is built for **defensive assessment and authorized testing** — see the disclaimer below.

<p align="center">
  <img src="https://github.com/user-attachments/assets/17fb0f1e-d1d9-4d78-8c36-06f3830d72fe" width="700" alt="Striker menu" />
</p>

## ✨ Features

| # | Module | What it does |
|---|--------|--------------|
| 1 | **Param Crawler (Advanced Scan)** | Crawls the target (robots.txt + sitemap seeded), collects parameterised URLs and forms, then runs SQLi + XSS + LFI against them |
| 2 | **SQLi** | Boolean-based (content-similarity), time-based blind, and error-based with DBMS fingerprinting (MySQL / PostgreSQL / MSSQL / Oracle) |
| 3 | **XSS** | Reflected XSS with context detection (HTML body / attribute / JavaScript / URL) |
| 4 | **LFI** | Path traversal + PHP/data wrappers, validated against `/etc/passwd` and Windows `win.ini` signatures |
| 5 | **WordPress** | Detects WP, version, active theme, plugins, REST API, and exposed endpoints (`wp-admin`, `wp-login`, `xmlrpc`, `wp-json`) |
| 6 | **WAF** | Fingerprints common WAFs via headers and behavioural probing (Cloudflare, Akamai, AWS, Azure, Sucuri, ModSecurity, …) |
| 7 | **DNS** | Record enumeration, threaded subdomain brute-force, and AXFR zone-transfer check |
| 8 | **Full Link Extractor** | Builds an interactive link-surface map (internal / external / assets / forms / emails / parameterised URLs) |
| 9 | **Reverse IP** | Resolves the host, PTR lookup, and co-hosted domain discovery via multiple providers |
| 10 | **WHOIS** | Registrar / registrant data for domains, plus net-range / org / ASN data for IPs |

## ⚙️ Requirements

- **Python 3.7+**
- Python packages: `requests`, `beautifulsoup4`, `lxml`, `colorama`
- Optional system binaries (used when present, with built-in fallbacks): `dig`, `nslookup`, `whois`

`requirements.txt`:

```text
requests
beautifulsoup4
lxml
colorama
```

## 📦 Installation

```bash
git clone https://github.com/xPloits3c/Striker.git
cd Striker
python -m venv striker_env
source striker_env/bin/activate        # Windows: striker_env\Scripts\activate
pip install -r requirements.txt
python striker.py
```

## ▶️ Usage

Striker is fully interactive — launch it and pick a module from the menu:

```bash
python3 striker.py
```

```
┌─ MAIN MENU ──────────────────────────────────────────────┐
  1) Param Crawler        6) WAF
  2) SQLi                 7) DNS
  3) XSS                  8) Full Link Extractor
  4) LFI                  9) Reverse IP
  5) WP                  10) WHOIS
  0) Exit
└──────────────────────────────────────────────────────────┘
```

**Example — full assessment:**

```
Select option: 1
Enter target URL: https://example.com
Max crawl depth (1-5, default 3): 3
```

Striker crawls the site, tests every parameterised URL, fingerprints WordPress and any WAF, then writes the reports.

## 📊 Output

Every scan is saved under `./reports/` in three formats:

- **`striker_report_<timestamp>.json`** — full structured results (findings + crawler/WAF/WP/DNS data)
- **`striker_report_<timestamp>.csv`** — flat vulnerability table (one row per finding)
- **`striker_report_<timestamp>.html`** — styled, shareable report

Modules 7–10 produce their own standalone HTML reports (DNS map, link-surface matrix, reverse-IP, WHOIS). Activity is also logged to `striker.log`.

## 🧠 Detection logic

Striker favours **confirmation over guessing** to keep false positives low:

- **Boolean-based SQLi** — compares the content similarity of TRUE vs FALSE payload responses against a baseline, rather than relying on exact matches.
- **Time-based blind SQLi** — triggers a delay (`SLEEP` / `pg_sleep` / `WAITFOR`) and confirms it across repeated requests.
- **Error-based SQLi** — flags only on an actual DBMS error fingerprint, not a generic "error" string.
- **Reflected XSS** — verifies the payload is reflected unescaped and reports the HTML context it lands in.
- **LFI** — confirms inclusion by matching known file signatures in the response.

Each finding carries a severity, a confidence score and a reproducible `curl` PoC command.

## ⚠️ Disclaimer

> [!WARNING]
> **Striker is provided for educational and authorized security-testing purposes only.**
> - You are solely responsible for complying with all applicable laws and for obtaining explicit, written authorization before scanning, testing, or probing any system, domain, or network you do not own.
> - Reverse IP and some lookups rely on third-party services; respect their terms of use and rate limits.
> - The authors and contributors accept no liability for misuse or for any damage resulting from the use of this tool.

## 👨‍💻 Author

Developed by **[`xPloits3c`](https://github.com/xPloits3c)**

## 📄 License

Released under the **MIT License**.
