# app/utils.py
import socket
import ssl
import re
import httpx
import builtwith
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin
from OpenSSL import crypto
from functools import lru_cache
import asyncio
import logging
from playwright.async_api import async_playwright
import urllib.robotparser

logging.basicConfig(level=logging.INFO)

# --------- Helper to decode byte keys/values ----------
def decode_bytes_dict(d: dict) -> dict:
    return {
        k.decode() if isinstance(k, bytes) else k:
        v.decode() if isinstance(v, bytes) else v
        for k, v in d.items()
    }

# --------- Caching DNS & SSL lookups ----------
@lru_cache(maxsize=128)
def get_dns_records(domain: str) -> dict:
    try:
        ip = socket.gethostbyname(domain)
        return {"A": [ip]}
    except:
        return {"A": []}

@lru_cache(maxsize=128)
def get_ssl_info(domain: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(3.0)
            s.connect((domain, 443))
            der = s.getpeercert(binary_form=True)
        pem = ssl.DER_cert_to_PEM_cert(der)
        cert = crypto.load_certificate(crypto.FILETYPE_PEM, pem)
        issuer = dict(cert.get_issuer().get_components())
        subject = dict(cert.get_subject().get_components())
        return {
            "issuer": decode_bytes_dict(issuer),
            "subject": decode_bytes_dict(subject),
            "notBefore": cert.get_notBefore().decode(),
            "notAfter": cert.get_notAfter().decode(),
        }
    except Exception as e:
        logging.warning(f"SSL info failed for {domain}: {e}")
        return {}

# --------- WAF detection ----------
def detect_waf(headers: dict) -> str:
    sigs = {
        "Cloudflare": ["cf-ray", "cloudflare"],
        "Sucuri": ["x-sucuri-id"],
        "Akamai": ["akamai"],
        "Imperva": ["incapsula"],
    }
    hl = {k.lower(): v.lower() for k, v in headers.items()}
    found = [name for name, toks in sigs.items() if any(t in hl for t in toks)]
    return ", ".join(found) or "None detected"

# --------- BuiltWith & Wappalyzer ----------
def detect_technologies_builtwith(url: str) -> dict:
    try:
        return builtwith.parse(url)
    except:
        return {}

def detect_technologies_wappalyzer(url: str, html: str, headers: dict) -> dict:
    try:
        from Wappalyzer import Wappalyzer, WebPage
        page = WebPage.new_from_string(
            html,
            url=url,
            headers={str(k): str(v) for k, v in headers.items()}
        )
        return Wappalyzer.latest().analyze(page)
    except Exception as e:
        logging.warning(f"Wappalyzer failed for {url}: {e}")
        return {}

# --------- HTML parsing ----------
def extract_links_and_scripts(html: str, base_url: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    css = [l["href"] for l in soup.find_all("link", rel="stylesheet") if l.get("href")]
    js  = [s["src"] for s in soup.find_all("script", src=True)]
    internal, external = [], []
    for a in soup.find_all("a", href=True):
        h = a["href"]
        if h.startswith("http"):
            (external if urlparse(h).netloc != urlparse(base_url).netloc else internal).append(h)
        elif h.startswith("/"):
            internal.append(urljoin(base_url, h))
    meta = [m.attrs for m in soup.find_all("meta")]
    return {
        "css_links": list(set(css)),
        "js_links": list(set(js)),
        "meta_tags": meta,
        "internal_links": list(set(internal)),
        "external_links": list(set(external)),
    }

# --------- Async HTTP client pooling ----------
_httpx_client: httpx.AsyncClient = None

def get_async_client() -> httpx.AsyncClient:
    global _httpx_client
    if _httpx_client is None:
        _httpx_client = httpx.AsyncClient(timeout=10)
    return _httpx_client

async def fetch_text(url: str) -> str:
    client = get_async_client()
    try:
        r = await client.get(url)
        return r.text
    except:
        return ""

# --------- Async port scanning ----------
async def scan_port(domain: str, port: int) -> bool:
    try:
        reader, writer = await asyncio.open_connection(domain, port)
        writer.close()
        return True
    except:
        return False

async def detect_ports(domain: str, ports: list[int]) -> dict:
    tasks = {p: asyncio.create_task(scan_port(domain, p)) for p in ports}
    results = {}
    for p, task in tasks.items():
        results[p] = await task
    return results

# --------- CSP parsing ----------
def analyze_csp(headers: dict) -> dict:
    csp = headers.get("Content-Security-Policy", "")
    directives = {}
    if csp:
        for part in csp.split(";"):
            k, *v = part.strip().split(" ")
            directives[k] = v
    return directives

# --------- robots.txt analysis ----------
@lru_cache(maxsize=64)
def analyze_robots(domain: str) -> dict:
    try:
        return asyncio.get_event_loop().run_until_complete(_fetch_and_parse_robots(domain))
    except:
        return {"robots_txt": False, "sitemaps": []}

async def _fetch_and_parse_robots(domain: str) -> dict:
    url = f"https://{domain}/robots.txt"
    client = get_async_client()
    try:
        r = await client.get(url)
        lines = r.text.splitlines()
        rp = urllib.robotparser.RobotFileParser()
        rp.parse(lines)
        return {"robots_txt": rp.can_fetch("*", url), "sitemaps": rp.site_maps() or []}
    except:
        return {"robots_txt": False, "sitemaps": []}

# --------- JavaScript detection (Async Playwright) ----------
STRICT_PATTERNS = {
    'React': [re.compile(r'/react(\.min)?\.js$', re.IGNORECASE), re.compile(r'\bReactDOM\b')],
    'Vue.js': [re.compile(r'/vue(\.min)?\.js$', re.IGNORECASE), re.compile(r'\bVue\.createApp\b')],
    'Angular': [re.compile(r'/angular(\.min)?\.js$', re.IGNORECASE), re.compile(r'\bng\.\b')],
    'jQuery': [re.compile(r'/jquery(\.min)?\.js$', re.IGNORECASE), re.compile(r'\$\(\s*document\b')],
    'Google Analytics': [re.compile(r'/gtag\.js$', re.IGNORECASE), re.compile(r'\bgtag\(')],
    'Chart.js': [re.compile(r'/chart(\.min)?\.js$', re.IGNORECASE), re.compile(r'\bChart\(')],
    'D3.js': [re.compile(r'/d3(\.min)?\.js$', re.IGNORECASE), re.compile(r'\bd3\.select\b')],
}

async def detect_js_technologies(js_urls: list, page_url: str) -> dict:
    ua = "Mozilla/5.0"
    result = {}
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        page = await browser.new_page(user_agent=ua)
        await page.goto(page_url, timeout=30000)
        content = await page.content()
        await browser.close()
        soup = BeautifulSoup(content, "html.parser")
        scripts = []
        for s in soup.find_all("script", src=True):
            src = s["src"]
            if src.startswith("//"):
                src = "https:" + src
            elif src.startswith("/"):
                src = page_url.rstrip("/") + src
            scripts.append(src)

    all_urls = set(js_urls) | set(scripts)
    for js in all_urls:
        libs = []
        for lib, patterns in STRICT_PATTERNS.items():
            if any(p.search(js) for p in patterns):
                libs.append(lib)
        if not libs:
            txt = await fetch_text(js)
            for lib, patterns in STRICT_PATTERNS.items():
                for pat in patterns[1:]:
                    if pat.search(txt):
                        libs.append(lib)
                        break
        result[js] = sorted(set(libs)) or ["None detected"]
    result["global"] = ["None detected"]
    return result

# --------- CSS detection ----------
async def detect_css_technologies(css_urls: list) -> dict:
    patterns = {
        "Tailwind CSS": re.compile(r"\btailwind\b"),
        "Bootstrap":    re.compile(r"\bbootstrap\b"),
        "Bulma":        re.compile(r"\bbulma\b"),
        "Materialize":  re.compile(r"\bmaterialize\b"),
        "Animate.css":  re.compile(r"\banimate\b"),
    }
    ua = "Mozilla/5.0"
    out = {}
    for css in css_urls:
        libs = []
        for lib, pat in patterns.items():
            if pat.search(css):
                libs.append(lib)
        if not libs:
            txt = await fetch_text(css)
            for lib, pat in patterns.items():
                if pat.search(txt):
                    libs.append(lib)
        out[css] = sorted(set(libs)) or ["None detected"]
    return out
