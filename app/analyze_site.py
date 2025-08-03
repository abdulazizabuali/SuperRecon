# app/analyze_site.py

import socket
import whois
import json
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse
import httpx
import asyncio

from app.utils import (
    get_dns_records, get_ssl_info, detect_waf,
    extract_links_and_scripts, detect_technologies_builtwith,
    detect_technologies_wappalyzer, detect_js_technologies,
    detect_css_technologies, detect_ports, analyze_csp,
    analyze_robots
)

logging.basicConfig(level=logging.INFO)

def safe_json(obj):
    try:
        return json.loads(json.dumps(obj, default=str))
    except:
        return {}

async def fetch_html(url: str) -> str:
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(url, timeout=10)
        return r.text
    except:
        return ""

async def run_recon(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    domain = urlparse(url).hostname or ""
    ts = datetime.now(timezone.utc).isoformat()
    data = {"url": url, "domain": domain, "timestamp": ts}

    # IP & WHOIS
    try:
        data["ip"] = socket.gethostbyname(domain)
    except:
        data["ip"] = None
    try:
        data["whois"] = safe_json(whois.whois(domain))
    except:
        data["whois"] = {}

    # DNS & SSL
    data["dns_records"] = get_dns_records(domain)
    data["ssl"] = get_ssl_info(domain)

    # HTTP fetch
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=15)
    except Exception as e:
        logging.warning(f"HTTP fetch failed for {url}: {e}")
        r = None

    if r:
        data["http_headers"] = dict(r.headers)
        data["cookies"] = r.cookies.jar
        data["security_headers"] = {
            h: r.headers.get(h, "") for h in [
                "Strict-Transport-Security", "Content-Security-Policy",
                "X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection"
            ]
        }
        data["waf"] = detect_waf(r.headers)
        data["csp"] = analyze_csp(r.headers)
    else:
        data.update({
            "http_headers": {}, "cookies": [],
            "security_headers": {}, "waf": "None detected", "csp": {}
        })

    # Links & assets
    html = await fetch_html(url)
    ext = extract_links_and_scripts(html, url)
    data.update(ext)

    # Ports
    ports_to_scan = [21, 22, 25, 80, 443, 3306, 8080, 8443]
    data["ports"] = await detect_ports(domain, ports_to_scan)

    # Robots
    data["robots"] = analyze_robots(domain)

    # Technologies
    data["technologies_wappalyzer"] = detect_technologies_wappalyzer(
        url, html, data.get("http_headers", {})
    )
    data["technologies_builtwith"] = detect_technologies_builtwith(url)
    data["js_tech"] = await detect_js_technologies(data.get("js_links", []), url)
    data["css_tech"] = await detect_css_technologies(data.get("css_links", []))

    # Placeholders & timestamp
    data.update({
        "cms": ["None detected"],
        "leaks": ["None detected"],
        "payment_methods": ["None detected"],
        "completed_at": datetime.now(timezone.utc).isoformat()
    })

    return safe_json({"success": True, "data": data})
