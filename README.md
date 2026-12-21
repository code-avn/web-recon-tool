
# Web Recon & Attack Surface Monitor

A lightweight, Python-based CLI reconnaissance tool for passive subdomain discovery, concurrent HTTP/HTTPS probing, security header auditing, and change tracking over time. Designed for authorized security testing, bug bounty reconnaissance workflows, and attack surface monitoring.

> **Disclaimer:** This tool is intended strictly for educational purposes and authorized security testing against domains you own or have explicit permission to assess.

## Features

- **Passive Subdomain Discovery:** Queries public Certificate Transparency (CT) logs via `crt.sh` to enumerate subdomains without sending intrusive traffic to the target.
- **Resilient HTTP Client:** Uses `requests.Session` with automatic retry logic and exponential backoff to gracefully handle `429 Too Many Requests` and transient `5xx` errors, paired with a custom `User-Agent`.
- **Concurrent Live Host Probing:** Multi-threaded probing (`ThreadPoolExecutor`) across HTTPS and HTTP to capture final URLs, HTTP status codes, page titles, and `Server` headers.
- **Security Header Audit:** Flags missing defensive headers on live endpoints:
  - `Strict-Transport-Security`
  - `Content-Security-Policy`
  - `X-Content-Type-Options`
  - `X-Frame-Options`
  - `Referrer-Policy`
- **Structured Reporting:** Exports timestamped results in both **JSON** (machine-readable for pipelines) and **Markdown** (human-readable summary tables).
- **Attack Surface Diffing (`--diff`):** Compares two historical JSON reports to highlight newly discovered subdomains, disappeared hosts, and newly missing security headers.

## Requirements

- Python 3.8+
- `requests`
- `beautifulsoup4`

## Installation

```bash
git clone [https://github.com/](https://github.com/)code-avn/web-recon-tool.git
cd web-recon-tool
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
