#!/usr/bin/env python3
import argparse
import json
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

import requests
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
]

def create_session():
    """Create a requests session with retry & backoff for 429/5xx errors."""
    session = requests.Session()
    retries = Retry(
        total=3,
        backoff_factor=1,  # waits 1s, 2s, 4s
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
    )
    adapter = HTTPAdapter(max_retries=retries)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "WebReconAuditor/1.0 (Authorized Testing)"})
    return session

def get_subdomains_from_crtsh(domain, session):
    """Query public Certificate Transparency logs via crt.sh."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    subdomains = set()
    try:
        resp = session.get(url, timeout=15)
        resp.raise_for_status()
        for entry in resp.json():
            names = entry.get("name_value", "").splitlines()
            for name in names:
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain):
                    subdomains.add(name)
    except Exception as e:
        print(f"[!] Error querying crt.sh: {e}", file=sys.stderr)
    return sorted(subdomains)

def probe_host(host, session, timeout=5):
    """Check if a host responds over HTTPS/HTTP and inspect headers."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            resp = session.get(url, timeout=timeout, allow_redirects=True)
            soup = BeautifulSoup(resp.text, "html.parser")
            title = soup.title.string.strip() if soup.title and soup.title.string else "N/A"
            missing_headers = [h for h in SECURITY_HEADERS if h not in resp.headers]

            return {
                "host": host,
                "url": resp.url,
                "status_code": resp.status_code,
                "title": title[:80],
                "server": resp.headers.get("Server", "Unknown"),
                "missing_security_headers": missing_headers,
            }
        except requests.RequestException:
            continue
    return None

def save_reports(domain, results):
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    json_file = f"recon_{domain}_{timestamp}.json"
    md_file = f"recon_{domain}_{timestamp}.md"

    with open(json_file, "w") as f:
        json.dump(results, f, indent=2)

    with open(md_file, "w") as f:
        f.write(f"# Recon Report: {domain}\n\n")
        f.write(f"**Generated:** {timestamp} UTC  \n")
        f.write(f"**Live Hosts Found:** {len(results)}\n\n")
        f.write("| Host | Status | Title | Server | Missing Headers |\n")
        f.write("| :--- | :--- | :--- | :--- | :--- |\n")
        for r in results:
            missing = ", ".join(r["missing_security_headers"]) or "None"
            f.write(f"| `{r['host']}` | {r['status_code']} | {r['title']} | {r['server']} | {missing} |\n")

    print(f"\n[+] Saved JSON report: {json_file}")
    print(f"[+] Saved Markdown report: {md_file}")

def diff_reports(old_file, new_file):
    """Compare two recon JSON reports and highlight new subdomains or changed headers."""
    with open(old_file, "r") as f:
        old_data = {item["host"]: item for item in json.load(f)}
    with open(new_file, "r") as f:
        new_data = {item["host"]: item for item in json.load(f)}

    old_hosts = set(old_data.keys())
    new_hosts = set(new_data.keys())

    added = sorted(new_hosts - old_hosts)
    removed = sorted(old_hosts - new_hosts)

    print(f"\n=== Recon Diff: {old_file} -> {new_file} ===")
    print(f"[+] New Live Subdomains ({len(added)}):")
    for host in added:
        print(f"    - {host} ({new_data[host]['status_code']})")

    print(f"\n[-] Disappeared Subdomains ({len(removed)}):")
    for host in removed:
        print(f"    - {host}")

    print("\n[~] Header Regressions (Newly Missing Security Headers):")
    changes = 0
    for host in sorted(old_hosts & new_hosts):
        old_missing = set(old_data[host].get("missing_security_headers", []))
        new_missing = set(new_data[host].get("missing_security_headers", []))
        regressed = sorted(new_missing - old_missing)
        if regressed:
            changes += 1
            print(f"    - {host}: newly missing {', '.join(regressed)}")
    if changes == 0:
        print("    None")

def main():
    parser = argparse.ArgumentParser(description="Passive Web Recon & Security Header Auditor")
    parser.add_argument("domain", help="Authorized target domain (e.g., example.com)")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Concurrent probe threads")
    parser.add_argument("--diff", nargs=2, metavar=("OLD_JSON", "NEW_JSON"), help="Compare two JSON reports")
    args = parser.parse_args()
    if args.diff:
        diff_reports(args.diff[0], args.diff[1])
        return
    session = create_session()

    print(f"[*] Gathering subdomains for {args.domain} via crt.sh...")
    subdomains = get_subdomains_from_crtsh(args.domain, session)
    print(f"[+] Found {len(subdomains)} unique subdomains.")

    if not subdomains:
        subdomains = [args.domain]

    print(f"[*] Probing live hosts with {args.threads} threads...")
    live_results = []
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        for res in executor.map(lambda h: probe_host(h, session), subdomains):
            if res:
                live_results.append(res)
                print(f"    [LIVE] {res['url']} ({res['status_code']}) - {res['title']}")

    save_reports(args.domain, live_results)

if __name__ == "__main__":
    main()
