# -*- coding: utf-8 -*-
from os import system, name
import os
import re
import json
import math
import time
import socket
import ssl
import hashlib
import zipfile
import shutil
import subprocess
import itertools
import string
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
from sys import stdout
import requests
from colorama import Fore, init

try:
    import socks  # noqa: F401
    HAS_SOCKS = True
except ImportError:
    HAS_SOCKS = False

try:
    import pyzipper
    HAS_PYZIPPER = True
except ImportError:
    HAS_PYZIPPER = False

try:
    import rarfile
    HAS_RARFILE = True
except ImportError:
    HAS_RARFILE = False

try:
    import py7zr
    HAS_PY7ZR = True
except ImportError:
    HAS_PY7ZR = False

try:
    import libarchive
    HAS_LIBARCHIVE = True
except ImportError:
    HAS_LIBARCHIVE = False

IS_TERMUX = "com.termux" in os.environ.get("PREFIX", "") or os.path.isdir("/data/data/com.termux")

C_BWHITE = Fore.LIGHTWHITE_EX
C_WHITE = Fore.WHITE
C_GRAY = Fore.LIGHTBLACK_EX

OUTPUT_DIR = "./3s_output"
RESEARCH_DIR = os.path.join(OUTPUT_DIR, "research")
UNLOCK_DIR = os.path.join(OUTPUT_DIR, "unlocked")
DOWNLOADS_DIR = os.path.join(OUTPUT_DIR, "downloads")
CYBER_DIR = os.path.join(OUTPUT_DIR, "cyber")
WEBGRAB_DIR = os.path.join(OUTPUT_DIR, "webgrab")
CONFIG_PATH = os.path.join(OUTPUT_DIR, "config.json")

DEFAULT_CONFIG = {
    "github_token": "",
    "default_wordlist": "",
    "threads": 4 if IS_TERMUX else 6,
}

# 10 مصادر GitHub حقيقية (مع أولوية لقوائم US و SOCKS5 و HTTP)
GITHUB_PROXY_SOURCES = [
    ("https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/countries/US/data.txt", "US"),
    ("https://cdn.jsdelivr.net/gh/proxyscrape/free-proxy-list@main/proxies/countries/US/data.txt", "US"),
    ("https://raw.githubusercontent.com/iplocate/free-proxy-list/main/countries/US/proxies.txt", "US"),
    ("https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt", "socks5"),
    ("https://cdn.jsdelivr.net/gh/proxyscrape/free-proxy-list@main/proxies/protocols/socks5/data.txt", "socks5"),
    ("https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/socks5/proxies.txt", "socks5"),
    ("https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/socks5.txt", "socks5"),
    ("https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt", "http"),
    ("https://cdn.jsdelivr.net/gh/proxyscrape/free-proxy-list@main/proxies/protocols/http/data.txt", "http"),
    ("https://raw.githubusercontent.com/FusionProxies/free-proxy-list/main/proxies/all.txt", "any"),
]


def resolve_user_path(raw_path):
    p = (raw_path or "").strip().strip('"').strip("'")
    if not p:
        return ""
    p = os.path.expanduser(p)
    if IS_TERMUX and p.startswith("/sdcard/"):
        alt = "/storage/emulated/0/" + p[len("/sdcard/"):]
        if os.path.exists(alt) or not os.path.exists(p):
            p = alt
    return p


def clear():
    if name == "nt":
        system("cls")
    else:
        system("clear")


def ensure_dirs():
    os.makedirs(RESEARCH_DIR, exist_ok=True)
    os.makedirs(UNLOCK_DIR, exist_ok=True)
    os.makedirs(DOWNLOADS_DIR, exist_ok=True)
    os.makedirs(CYBER_DIR, exist_ok=True)
    os.makedirs(WEBGRAB_DIR, exist_ok=True)


def is_within_directory(base_dir, target_path):
    base_abs = os.path.abspath(base_dir)
    target_abs = os.path.abspath(target_path)
    try:
        return os.path.commonpath([base_abs, target_abs]) == base_abs
    except ValueError:
        return False


def safe_join(base_dir, relative_name):
    cleaned = str(relative_name).replace("\\", "/").lstrip("/")
    parts = [p for p in cleaned.split("/") if p not in ("", ".", "..")]
    candidate = os.path.join(base_dir, *parts) if parts else base_dir
    if not is_within_directory(base_dir, candidate):
        raise ValueError(f"Unsafe path detected: {relative_name}")
    return candidate


def load_config():
    ensure_dirs()
    cfg = DEFAULT_CONFIG.copy()
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    cfg.update(data)
        except Exception as e:
            stdout.write(C_GRAY + f" [!] Config load warning: {e}\n")
    return cfg


def save_config(cfg):
    ensure_dirs()
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)


def sanitize_filename(text, fallback="result", max_len=40):
    cleaned = re.sub(r"[^\w\-_ ]+", "", text).strip()
    cleaned = re.sub(r"\s+", "_", cleaned)
    return (cleaned or fallback)[:max_len]


# ================= 10 GitHub Proxy Sources =================

def normalize_proxy_url(raw_line, default_scheme="http"):
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return ""
    line = re.sub(r"^\[\d+\]\s*", "", line)
    if "|" in line:
        line = line.split("|", 1)[0].strip()
    if not line:
        return ""

    if "://" not in line:
        scheme = default_scheme if default_scheme in ("http", "https", "socks4", "socks5") else "http"
        line = f"{scheme}://{line}"

    parsed = urlparse(line)
    if parsed.scheme not in ("http", "https", "socks4", "socks5", "socks5h"):
        return ""
    if parsed.scheme.startswith("socks") and not HAS_SOCKS:
        return ""
    if not parsed.hostname or not parsed.port:
        return ""
    return f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"


def build_proxy_dict(proxy_url):
    if not proxy_url:
        return None
    return {
        "http": proxy_url,
        "https": proxy_url,
    }


def _fetch_one_github_source(src_info):
    url, hint = src_info
    scheme = hint if hint in ("http", "socks4", "socks5") else "http"
    collected = []
    try:
        r = requests.get(
            url,
            headers={"User-Agent": "3S-GitHub-ProxyFetcher/1.0"},
            timeout=12,
        )
        r.raise_for_status()
        for line in r.text.splitlines():
            p = normalize_proxy_url(line, default_scheme=scheme)
            if p:
                collected.append(p)
    except Exception:
        pass
    return hint, collected


def fetch_github_proxies(prefer_us=True, max_total=400):
    if not HAS_SOCKS:
        stdout.write(C_GRAY + " [!] Tip: install 'pysocks' for SOCKS4/5 proxy support in Termux.\n")

    us_proxies = []
    other_proxies = []
    seen = set()

    stdout.write(C_GRAY + f" [*] Fetching proxies from {len(GITHUB_PROXY_SOURCES)} GitHub sources...\n")
    with ThreadPoolExecutor(max_workers=8 if IS_TERMUX else 10) as ex:
        futures = [ex.submit(_fetch_one_github_source, s) for s in GITHUB_PROXY_SOURCES]
        for fut in as_completed(futures):
            hint, plist = fut.result()
            for p in plist:
                if p in seen:
                    continue
                seen.add(p)
                if hint == "US":
                    us_proxies.append(p)
                else:
                    other_proxies.append(p)

    ordered = (us_proxies + other_proxies) if prefer_us else (other_proxies + us_proxies)
    stdout.write(
        C_GRAY + " [+] " + C_WHITE +
        f"Collected {len(ordered)} unique proxies (US first: {len(us_proxies)} US).\n"
    )
    return ordered[:max_total]


def test_single_proxy_telegram(proxy_url, bot_token, timeout=6):
    proxies = build_proxy_dict(proxy_url)
    start_t = time.time()
    try:
        r = requests.get(
            f"https://api.telegram.org/bot{bot_token}/getMe",
            proxies=proxies,
            timeout=timeout,
        )
        data = r.json() if r.content else {}
        if r.ok and data.get("ok"):
            latency = round((time.time() - start_t) * 1000)
            return True, proxy_url, latency
    except Exception:
        pass
    return False, proxy_url, 99999


def find_working_telegram_proxies(bot_token, candidates, max_check=120, max_workers=16):
    to_test = candidates[:max_check]
    if not to_test:
        return []

    workers = 12 if IS_TERMUX else max_workers
    stdout.write(C_GRAY + f" [*] Testing {len(to_test)} GitHub proxies against Telegram API...\n")
    working = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = [ex.submit(test_single_proxy_telegram, p, bot_token, 6) for p in to_test]
        for fut in as_completed(futures):
            ok, p_url, latency = fut.result()
            if ok:
                working.append((latency, p_url))
                stdout.write(f" {C_BWHITE}[OK]{C_WHITE} {p_url} {C_GRAY}({latency}ms)\n")
                if len(working) >= 6:
                    break

    working.sort(key=lambda x: x[0])
    return [p for _, p in working]


# ================= 1. Research (GitHub Search + Filters + ZIP Download) =================

def search_github(query, lang="", sort_by="best-match", per_page=10):
    cfg = load_config()
    q_parts = [query.strip()]
    if lang.strip():
        q_parts.append(f"language:{lang.strip()}")

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "3S-Research-Console",
    }
    gh_token = (os.environ.get("GITHUB_TOKEN") or cfg.get("github_token") or "").strip()
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    params = {
        "q": " ".join(q_parts),
        "order": "desc",
        "per_page": per_page,
    }
    if sort_by in ("stars", "updated", "forks"):
        params["sort"] = sort_by

    resp = requests.get("https://api.github.com/search/repositories", headers=headers, params=params, timeout=25)
    resp.raise_for_status()
    data = resp.json()
    return data.get("items", []), data.get("total_count", 0)


def save_research_results(query, items):
    ensure_dirs()
    base = sanitize_filename(query, fallback="github_research")
    ts = int(time.time())
    json_path = os.path.join(RESEARCH_DIR, f"{base}_{ts}.json")
    txt_path = os.path.join(RESEARCH_DIR, f"{base}_{ts}.txt")

    records = []
    for repo in items:
        records.append({
            "full_name": repo.get("full_name", ""),
            "url": repo.get("html_url", ""),
            "default_branch": repo.get("default_branch", "main"),
            "stars": repo.get("stargazers_count", 0),
            "language": repo.get("language") or "N/A",
            "description": repo.get("description") or "",
        })

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2, ensure_ascii=False)

    with open(txt_path, "w", encoding="utf-8") as f:
        for i, r in enumerate(records, start=1):
            f.write(f"{i}. {r['full_name']} | Stars: {r['stars']} | Lang: {r['language']}\n")
            f.write(f"   URL: {r['url']}\n")
            f.write(f"   Desc: {r['description']}\n\n")

    return os.path.abspath(json_path), os.path.abspath(txt_path)


def download_repo_zip(repo):
    ensure_dirs()
    full_name = repo.get("full_name", "")
    branch = repo.get("default_branch") or "main"
    if not full_name:
        return False, "Missing repository name."

    cfg = load_config()
    headers = {"User-Agent": "3S-Research-Console"}
    gh_token = (os.environ.get("GITHUB_TOKEN") or cfg.get("github_token") or "").strip()
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    zip_url = f"https://github.com/{full_name}/archive/refs/heads/{branch}.zip"
    safe_name = sanitize_filename(full_name.replace("/", "_"), fallback="repo")
    out_file = os.path.abspath(os.path.join(DOWNLOADS_DIR, f"{safe_name}_{branch}.zip"))

    try:
        r = requests.get(zip_url, headers=headers, timeout=60, stream=True)
        r.raise_for_status()
        with open(out_file, "wb") as f:
            for chunk in r.iter_content(chunk_size=65536):
                if chunk:
                    f.write(chunk)
        return True, out_file
    except Exception as e:
        return False, str(e)


def tool_research():
    stdout.write(C_GRAY + " [research] " + C_WHITE + "Query: " + C_BWHITE)
    query = input().strip()
    if not query:
        stdout.write(C_GRAY + " [!] " + C_WHITE + "Query cannot be empty.\n")
        return

    stdout.write(C_GRAY + " [research] " + C_WHITE + "Language filter (Enter to skip): " + C_BWHITE)
    lang = input().strip()

    stdout.write(C_GRAY + " [research] " + C_WHITE + "Sort [best-match / stars / updated]: " + C_BWHITE)
    sort_by = (input().strip().lower() or "best-match")

    stdout.write(C_GRAY + " [*] " + C_WHITE + f"Searching GitHub for '{query}'...\n\n")
    try:
        items, total = search_github(query, lang=lang, sort_by=sort_by, per_page=10)
    except Exception as e:
        stdout.write(C_GRAY + " [!] " + C_WHITE + f"Search failed: {e}\n")
        return

    if not items:
        stdout.write(C_GRAY + " [*] " + C_WHITE + "No repositories found.\n")
        return

    stdout.write(C_GRAY + " [*] " + C_BWHITE + f"Total results: {total} (showing top {len(items)}):\n\n")
    for idx, repo in enumerate(items, start=1):
        name_full = repo.get("full_name", "Unknown")
        url = repo.get("html_url", "")
        stars = repo.get("stargazers_count", 0)
        repo_lang = repo.get("language") or "N/A"
        desc = (repo.get("description") or "No description").strip()

        stdout.write(C_BWHITE + f"{idx}. {name_full} " + C_GRAY + f"[{repo_lang} | ★ {stars}]\n")
        stdout.write(C_WHITE + f"   Link: {C_BWHITE}{url}\n")
        stdout.write(C_GRAY + f"   {desc}\n\n")

    _, txt_path = save_research_results(query, items)
    stdout.write(C_GRAY + " [+] " + C_WHITE + f"Saved: {txt_path}\n")

    stdout.write(C_GRAY + " [research] " + C_WHITE + "Download ZIP for result # (Enter to skip): " + C_BWHITE)
    pick = input().strip()
    if pick.isdigit():
        idx = int(pick)
        if 1 <= idx <= len(items):
            stdout.write(C_GRAY + " [*] " + C_WHITE + "Downloading ZIP...\n")
            ok, info = download_repo_zip(items[idx - 1])
            if ok:
                stdout.write(C_GRAY + " [+] " + C_BWHITE + f"Downloaded ZIP to: {info}\n")
            else:
                stdout.write(C_GRAY + " [!] " + C_WHITE + f"Download failed: {info}\n")


# ================= 2. Unlock Compressed File =================

COMMON_PASSWORDS = [
    "", "1234", "12345", "123456", "1234567", "12345678", "123456789", "1234567890",
    "112233", "11223344", "121212", "000000", "111111", "654321", "987654321",
    "password", "pass", "admin", "root", "user", "test", "qwerty", "abc123",
    "0000", "1111", "9999", "secret", "letmein", "welcome", "archive", "zip",
]


def detect_archive_format(file_path):
    try:
        with open(file_path, "rb") as f:
            header = f.read(16)
    except Exception:
        return "unknown"

    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if header.startswith(b"Rar!\x1a\x07\x00") or header.startswith(b"Rar!\x1a\x07\x01\x00"):
        return "rar"
    if header.startswith(b"7z\xbc\xaf'\x1c"):
        return "7z"
    if header.startswith(b"\x1f\x8b"):
        return "gz"

    ext = os.path.splitext(file_path)[1].lower().lstrip(".")
    return ext or "unknown"


def get_available_libs():
    libs = ["zipfile"]
    if HAS_PYZIPPER:
        libs.append("pyzipper")
    if HAS_RARFILE:
        libs.append("rarfile")
    if HAS_PY7ZR:
        libs.append("py7zr")
    if HAS_LIBARCHIVE:
        libs.append("libarchive")
    if shutil.which("7z") or shutil.which("7zz"):
        libs.append("7z-cli")
    if shutil.which("unrar"):
        libs.append("unrar-cli")
    return libs


def has_extracted_files(dest_dir):
    for _, _, files in os.walk(dest_dir):
        if files:
            return True
    return False


def _safe_extract_zip_member(zf, member_name, dest_dir, pwd_bytes):
    target_path = safe_join(dest_dir, member_name)
    if member_name.endswith("/"):
        os.makedirs(target_path, exist_ok=True)
        return
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    with zf.open(member_name, pwd=pwd_bytes) as src, open(target_path, "wb") as dst:
        shutil.copyfileobj(src, dst)


def try_extract_single_candidate(archive_path, fmt, dest_dir, password=None):
    os.makedirs(dest_dir, exist_ok=True)
    pwd_bytes = password.encode("utf-8") if password is not None else None

    if HAS_PYZIPPER and (fmt == "zip" or zipfile.is_zipfile(archive_path)):
        try:
            with pyzipper.AESZipFile(archive_path, "r") as zf:
                for name_item in zf.namelist():
                    _safe_extract_zip_member(zf, name_item, dest_dir, pwd_bytes)
            if has_extracted_files(dest_dir):
                return True, "pyzipper"
        except Exception:
            shutil.rmtree(dest_dir, ignore_errors=True)
            os.makedirs(dest_dir, exist_ok=True)

    if fmt == "zip" or zipfile.is_zipfile(archive_path):
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for name_item in zf.namelist():
                    _safe_extract_zip_member(zf, name_item, dest_dir, pwd_bytes)
            if has_extracted_files(dest_dir):
                return True, "zipfile"
        except Exception:
            shutil.rmtree(dest_dir, ignore_errors=True)
            os.makedirs(dest_dir, exist_ok=True)

    if HAS_RARFILE and fmt == "rar":
        try:
            with rarfile.RarFile(archive_path, "r") as rf:
                if password:
                    rf.setpassword(password)
                for info_item in rf.infolist():
                    target_path = safe_join(dest_dir, info_item.filename)
                    if info_item.isdir():
                        os.makedirs(target_path, exist_ok=True)
                    else:
                        os.makedirs(os.path.dirname(target_path), exist_ok=True)
                        with rf.open(info_item) as src, open(target_path, "wb") as dst:
                            shutil.copyfileobj(src, dst)
            if has_extracted_files(dest_dir):
                return True, "rarfile"
        except Exception:
            shutil.rmtree(dest_dir, ignore_errors=True)
            os.makedirs(dest_dir, exist_ok=True)

    if HAS_PY7ZR and fmt == "7z":
        try:
            with py7zr.SevenZipFile(archive_path, mode="r", password=password) as szf:
                szf.extractall(path=dest_dir)
            if has_extracted_files(dest_dir):
                return True, "py7zr"
        except Exception:
            shutil.rmtree(dest_dir, ignore_errors=True)
            os.makedirs(dest_dir, exist_ok=True)

    if HAS_LIBARCHIVE:
        try:
            with libarchive.file_reader(archive_path) as entries:
                for entry in entries:
                    if not entry.pathname:
                        continue
                    out_path = safe_join(dest_dir, entry.pathname)
                    if entry.isdir:
                        os.makedirs(out_path, exist_ok=True)
                    else:
                        os.makedirs(os.path.dirname(out_path), exist_ok=True)
                        with open(out_path, "wb") as out_f:
                            for block in entry.get_blocks():
                                out_f.write(block)
            if has_extracted_files(dest_dir):
                return True, "libarchive"
        except Exception:
            shutil.rmtree(dest_dir, ignore_errors=True)
            os.makedirs(dest_dir, exist_ok=True)

    seven_zip = shutil.which("7z") or shutil.which("7zz")
    if seven_zip:
        cmd = [seven_zip, "x", f"-o{dest_dir}", "-y"]
        cmd.append(f"-p{password}" if password is not None else "-p")
        cmd.append(archive_path)
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode == 0 and has_extracted_files(dest_dir):
            return True, "7z-cli"

    unrar = shutil.which("unrar")
    if unrar and fmt == "rar":
        cmd = [unrar, "x", "-y"]
        cmd.append(f"-p{password}" if password else "-p-")
        cmd.extend([archive_path, dest_dir + os.sep])
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode == 0 and has_extracted_files(dest_dir):
            return True, "unrar-cli"

    shutil.rmtree(dest_dir, ignore_errors=True)
    return False, None


def build_base_word_variants(base_word):
    w = base_word.strip()
    if not w:
        return []
    variants = {
        w, w.lower(), w.upper(), w.capitalize(),
        f"{w}123", f"{w}1234", f"{w}2024", f"{w}2025", f"{w}2026",
        f"{w.capitalize()}123", f"{w.capitalize()}2025", f"{w.capitalize()}2026",
        f"{w}@123", f"{w.capitalize()}@123", f"{w}!", f"{w}_123",
    }
    for n in range(0, 100):
        variants.add(f"{w}{n}")
        variants.add(f"{w.capitalize()}{n}")
    return list(variants)


def generate_guess_candidates(wordlist_path="", base_word="", max_digits=4):
    seen = set()

    for bw in build_base_word_variants(base_word):
        if bw not in seen:
            seen.add(bw)
            yield bw

    resolved_wl = resolve_user_path(wordlist_path)
    if resolved_wl and os.path.isfile(resolved_wl):
        with open(resolved_wl, "r", encoding="utf-8", errors="ignore") as wf:
            for line in wf:
                cand = line.rstrip("\r\n")
                if cand not in seen:
                    seen.add(cand)
                    yield cand

    for p in COMMON_PASSWORDS:
        if p not in seen:
            seen.add(p)
            yield p

    digits = string.digits
    for length in range(1, max_digits + 1):
        for tup in itertools.product(digits, repeat=length):
            cand = "".join(tup)
            if cand not in seen:
                seen.add(cand)
                yield cand

    lower = string.ascii_lowercase
    for length in range(1, 4):
        for tup in itertools.product(lower, repeat=length):
            cand = "".join(tup)
            if cand not in seen:
                seen.add(cand)
                yield cand


def _cleanup_temp_dirs(temp_dirs, keep_dir=None):
    for t_dir in temp_dirs:
        if t_dir != keep_dir and os.path.exists(t_dir):
            shutil.rmtree(t_dir, ignore_errors=True)


def tool_unlock():
    ensure_dirs()
    cfg = load_config()
    libs = get_available_libs()
    stdout.write(C_GRAY + " [*] " + C_WHITE + f"Active tools: {', '.join(libs)}\n")

    stdout.write(C_GRAY + " [unlock] " + C_WHITE + "File path (e.g. ~/storage/shared/a.zip): " + C_BWHITE)
    archive_path = resolve_user_path(input())
    if not archive_path or not os.path.isfile(archive_path):
        stdout.write(C_GRAY + " [!] " + C_WHITE + "File not found (check termux-setup-storage & path).\n")
        return

    fmt = detect_archive_format(archive_path)
    stdout.write(C_GRAY + " [*] " + C_WHITE + f"Detected format: {C_BWHITE}{fmt.upper()}\n")

    stdout.write(C_GRAY + " [unlock] " + C_WHITE + "Key (Enter to skip): " + C_BWHITE)
    user_key = input().strip()

    default_wl = cfg.get("default_wordlist", "")
    prompt_wl = f"Wordlist path [{default_wl}]: " if default_wl else "Wordlist path (Enter to skip): "
    stdout.write(C_GRAY + " [unlock] " + C_WHITE + prompt_wl + C_BWHITE)
    wordlist_path = resolve_user_path(input()) or default_wl

    stdout.write(C_GRAY + " [unlock] " + C_WHITE + "Base word hint (Enter to skip): " + C_BWHITE)
    base_word = input().strip()

    stdout.write(C_GRAY + " [unlock] " + C_WHITE + "Max digit length [default 4]: " + C_BWHITE)
    raw_digits = input().strip()
    max_digits = int(raw_digits) if raw_digits.isdigit() and 1 <= int(raw_digits) <= 6 else 4

    base_name = sanitize_filename(os.path.splitext(os.path.basename(archive_path))[0], fallback="extracted")
    final_dir = os.path.abspath(os.path.join(UNLOCK_DIR, f"{base_name}_{int(time.time())}"))

    if user_key:
        stdout.write(C_GRAY + " [*] " + C_WHITE + "Trying provided key...\n")
        ok, used_lib = try_extract_single_candidate(archive_path, fmt, final_dir, password=user_key)
        if ok:
            stdout.write(C_GRAY + " [+] " + C_BWHITE + f"Unlocked via {used_lib}! Saved to: {final_dir}\n")
            return
        stdout.write(C_GRAY + " [!] " + C_WHITE + "Provided key did not match. Trying no-key & guessing...\n")

    ok, used_lib = try_extract_single_candidate(archive_path, fmt, final_dir, password=None)
    if ok:
        stdout.write(C_GRAY + " [+] " + C_BWHITE + f"Extracted without key via {used_lib} to: {final_dir}\n")
        return

    max_w = 8 if IS_TERMUX else 16
    workers = max(1, min(max_w, int(cfg.get("threads") or (4 if IS_TERMUX else 6))))
    stdout.write(C_GRAY + " [*] " + C_WHITE + f"Guessing keys with {workers} threads (Ctrl+C to stop)...\n")

    start_t = time.time()
    attempts = 0
    found_result = None
    batch_size = workers * 25
    gen = generate_guess_candidates(wordlist_path=wordlist_path, base_word=base_word, max_digits=max_digits)
    all_temp_dirs = []

    try:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            while True:
                batch = list(itertools.islice(gen, batch_size))
                if not batch:
                    break

                futures = {}
                batch_temp_dirs = []
                for idx_in_batch, cand in enumerate(batch):
                    temp_dir = f"{final_dir}_tmp_{attempts + idx_in_batch}"
                    batch_temp_dirs.append(temp_dir)
                    all_temp_dirs.append(temp_dir)
                    fut = executor.submit(try_extract_single_candidate, archive_path, fmt, temp_dir, cand)
                    futures[fut] = (cand, temp_dir)

                for fut in as_completed(futures):
                    attempts += 1
                    cand, temp_dir = futures[fut]
                    try:
                        ok, used_lib = fut.result()
                    except Exception:
                        ok, used_lib = False, None

                    if ok and not found_result:
                        found_result = (cand, used_lib, temp_dir)
                        _cleanup_temp_dirs(batch_temp_dirs, keep_dir=temp_dir)
                        break
                    elif os.path.exists(temp_dir):
                        shutil.rmtree(temp_dir, ignore_errors=True)

                if found_result:
                    break

                elapsed = max(time.time() - start_t, 0.01)
                rate = round(attempts / elapsed, 1)
                stdout.write(f"\r{C_GRAY} [*] Tried {attempts} keys ({rate} keys/s)...{C_WHITE}")
                stdout.flush()

    except KeyboardInterrupt:
        stdout.write("\n" + C_GRAY + " [!] " + C_WHITE + f"Stopped by user after {attempts} attempts.\n")
        _cleanup_temp_dirs(all_temp_dirs)
        return

    stdout.write("\n")
    if found_result:
        cand, used_lib, temp_dir = found_result
        _cleanup_temp_dirs(all_temp_dirs, keep_dir=temp_dir)
        os.makedirs(os.path.dirname(final_dir), exist_ok=True)
        shutil.move(temp_dir, final_dir)
        stdout.write(
            C_GRAY + " [+] " + C_BWHITE +
            f"Unlocked with '{cand}' via {used_lib} after {attempts} tries! Saved to: {final_dir}\n"
        )
    else:
        _cleanup_temp_dirs(all_temp_dirs)
        stdout.write(C_GRAY + " [!] " + C_WHITE + f"Could not unlock after {attempts} attempts.\n")


# ================= 3. Files & Config =================

def tool_files():
    ensure_dirs()
    stdout.write("\n" + C_BWHITE + " --- Extracted, Downloaded, Cyber & WebGrab Items ---\n")
    for label, folder in [
        ("Unlocked", UNLOCK_DIR),
        ("Downloads", DOWNLOADS_DIR),
        ("Research", RESEARCH_DIR),
        ("Cyber", CYBER_DIR),
        ("WebGrab", WEBGRAB_DIR),
    ]:
        entries = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
        stdout.write(C_BWHITE + f" [{label}] " + C_GRAY + f"({os.path.abspath(folder)})\n")
        if not entries:
            stdout.write(C_GRAY + "   (empty)\n")
        else:
            for item in entries[-10:]:
                stdout.write(C_WHITE + f"   - {item}\n")
    stdout.write("\n")


def tool_config():
    cfg = load_config()
    max_w = 8 if IS_TERMUX else 16
    stdout.write("\n" + C_BWHITE + " --- 3S Configuration ---\n")
    stdout.write(C_GRAY + " [config] " + C_WHITE + f"GitHub Token (current: {'set' if cfg.get('github_token') else 'none'}): " + C_BWHITE)
    tok = input().strip()
    if tok:
        cfg["github_token"] = tok

    stdout.write(C_GRAY + " [config] " + C_WHITE + f"Default Wordlist [{cfg.get('default_wordlist') or 'none'}]: " + C_BWHITE)
    wl = resolve_user_path(input())
    if wl:
        cfg["default_wordlist"] = wl

    stdout.write(C_GRAY + " [config] " + C_WHITE + f"Threads [1-{max_w}, current {cfg.get('threads', 4)}]: " + C_BWHITE)
    th = input().strip()
    if th.isdigit() and 1 <= int(th) <= max_w:
        cfg["threads"] = int(th)

    save_config(cfg)
    stdout.write(C_GRAY + " [+] " + C_BWHITE + f"Configuration saved to {os.path.abspath(CONFIG_PATH)}\n\n")


# ================= 4. Buttons 7-11 (ddos + 4 Cyber Tools) =================

def tool_ddos():
    stdout.write(C_GRAY + " [ddos] " + C_WHITE + "Target URL: " + C_BWHITE)
    raw_url = input().strip()
    if not raw_url:
        stdout.write(C_GRAY + " [!] " + C_WHITE + "URL cannot be empty.\n")
        return

    if not raw_url.startswith(("http://", "https://")):
        raw_url = "http://" + raw_url

    parsed = urlparse(raw_url)
    if not parsed.netloc:
        stdout.write(C_GRAY + " [!] " + C_WHITE + "Invalid URL.\n")
        return

    stdout.write(C_GRAY + " [ddos] " + C_WHITE + "Cycles count [1-100, default 10]: " + C_BWHITE)
    raw_cycles = input().strip()
    cycles = int(raw_cycles) if raw_cycles.isdigit() and 1 <= int(raw_cycles) <= 100 else 10

    stdout.write(C_GRAY + " [ddos] " + C_WHITE + "Delay between open/close cycles in sec [default 0.2]: " + C_BWHITE)
    raw_delay = input().strip()
    try:
        delay = max(0.05, min(5.0, float(raw_delay))) if raw_delay else 0.2
    except ValueError:
        delay = 0.2

    stdout.write(
        "\n" + C_GRAY + " [!] " + C_BWHITE +
        f"Permission required: Open & close connection to '{raw_url}' for {cycles} cycle(s)? (y/n): " + C_WHITE
    )
    confirm = input().strip().lower()
    if confirm not in ("y", "yes"):
        stdout.write(C_GRAY + " [*] " + C_WHITE + "Cancelled by user.\n")
        return

    ok_count = 0
    err_count = 0
    start_t = time.time()

    stdout.write(C_GRAY + " [*] " + C_WHITE + "Starting open/request/close cycles (Ctrl+C to stop)...\n")
    try:
        for i in range(1, cycles + 1):
            session = requests.Session()
            session.headers.update({"User-Agent": "3S-CycleProbe/1.0", "Connection": "close"})
            try:
                resp = session.get(raw_url, timeout=10)
                ok_count += 1
                code = resp.status_code
            except Exception as e:
                err_count += 1
                code = f"ERR({type(e).__name__})"
            finally:
                session.close()

            stdout.write(C_GRAY + f"   Cycle {i}/{cycles} -> {C_BWHITE}{code}\n")
            stdout.flush()
            if i < cycles:
                time.sleep(delay)
    except KeyboardInterrupt:
        stdout.write("\n" + C_GRAY + " [!] " + C_WHITE + "Stopped early by user.\n")

    elapsed = round(time.time() - start_t, 2)
    stdout.write(
        C_GRAY + " [+] " + C_BWHITE +
        f"Done in {elapsed}s | Success: {ok_count} | Errors: {err_count}\n"
    )


def tool_secscan():
    stdout.write(C_GRAY + " [secscan] " + C_WHITE + "Target URL or domain: " + C_BWHITE)
    target = input().strip()
    if not target:
        stdout.write(C_GRAY + " [!] " + C_WHITE + "Target cannot be empty.\n")
        return

    url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    parsed = urlparse(url)
    host = parsed.hostname

    security_headers = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]

    stdout.write(C_GRAY + " [*] " + C_WHITE + f"Auditing {url}...\n\n")
    try:
        r = requests.get(url, timeout=15, allow_redirects=True)
        stdout.write(C_BWHITE + f" Status: {r.status_code} | Final URL: {r.url}\n")
        stdout.write(C_GRAY + " --- Security Headers ---\n")
        for h in security_headers:
            val = r.headers.get(h)
            if val:
                stdout.write(f" {C_BWHITE}[PRESENT]{C_WHITE} {h}: {C_GRAY}{val}\n")
            else:
                stdout.write(f" {C_GRAY}[MISSING]{C_WHITE} {h}\n")
    except requests.exceptions.SSLError as e:
        stdout.write(C_GRAY + " [!] " + C_WHITE + f"SSL error during HTTP audit: {e}\n")
    except Exception as e:
        stdout.write(C_GRAY + " [!] " + C_WHITE + f"HTTP audit failed: {e}\n")

    if host:
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
                s.settimeout(6)
                s.connect((host, 443))
                cert = s.getpeercert()
                tls_ver = s.version()
            stdout.write(C_GRAY + " --- TLS Info ---\n")
            stdout.write(f" {C_WHITE}Protocol : {C_BWHITE}{tls_ver}\n")
            stdout.write(f" {C_WHITE}Expires  : {C_BWHITE}{cert.get('notAfter', 'N/A')}\n")
        except Exception as e:
            stdout.write(C_GRAY + " [!] " + C_WHITE + f"TLS check failed: {e}\n")
    stdout.write("\n")


def tool_portscan():
    stdout.write(C_GRAY + " [portscan] " + C_WHITE + "Host / IP: " + C_BWHITE)
    host = input().strip()
    if not host:
        stdout.write(C_GRAY + " [!] " + C_WHITE + "Host cannot be empty.\n")
        return

    stdout.write(C_GRAY + " [portscan] " + C_WHITE + "Ports (e.g. 21,22,80,443 or Enter for common): " + C_BWHITE)
    raw_ports = input().strip()

    if raw_ports:
        ports = []
        for part in raw_ports.split(","):
            part = part.strip()
            if part.isdigit() and 1 <= int(part) <= 65535:
                ports.append(int(part))
    else:
        ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 8080, 8443]

    if not ports:
        stdout.write(C_GRAY + " [!] " + C_WHITE + "No valid ports specified.\n")
        return

    stdout.write(C_GRAY + " [*] " + C_WHITE + f"Scanning {len(ports)} port(s) on {host}...\n")
    open_ports = []
    for p in ports:
        try:
            with socket.create_connection((host, p), timeout=2.0) as sock:
                sock.settimeout(1.5)
                banner = ""
                try:
                    data = sock.recv(128)
                    banner = data.decode("utf-8", errors="ignore").strip().replace("\r", " ").replace("\n", " ")
                except Exception:
                    pass
                open_ports.append((p, banner))
                extra = f" | {banner[:50]}" if banner else ""
                stdout.write(f" {C_BWHITE}[OPEN]{C_WHITE} Port {p}{C_GRAY}{extra}\n")
        except Exception:
            pass

    stdout.write(C_GRAY + " [+] " + C_BWHITE + f"Scan complete. Open ports: {len(open_ports)}/{len(ports)}\n\n")


def tool_subenum():
    stdout.write(C_GRAY + " [subenum] " + C_WHITE + "Root domain (e.g. example.com): " + C_BWHITE)
    domain = input().strip().lower()
    if not domain:
        stdout.write(C_GRAY + " [!] " + C_WHITE + "Domain cannot be empty.\n")
        return

    stdout.write(C_GRAY + " [*] " + C_WHITE + f"Querying CT logs for '{domain}'...\n")
    try:
        r = requests.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=25)
        r.raise_for_status()
        entries = r.json()
    except Exception as e:
        stdout.write(C_GRAY + " [!] " + C_WHITE + f"Subdomain lookup failed: {e}\n")
        return

    subs = set()
    for item in entries:
        name_val = item.get("name_value", "")
        for line in str(name_val).splitlines():
            clean = line.strip().lstrip("*.").lower()
            if clean.endswith(domain) and "." in clean:
                subs.add(clean)

    sorted_subs = sorted(subs)
    if not sorted_subs:
        stdout.write(C_GRAY + " [*] " + C_WHITE + "No subdomains found.\n")
        return

    stdout.write(C_GRAY + " [*] " + C_BWHITE + f"Found {len(sorted_subs)} subdomain(s):\n")
    for s in sorted_subs[:30]:
        stdout.write(f"   - {C_WHITE}{s}\n")
    if len(sorted_subs) > 30:
        stdout.write(C_GRAY + f"   ... and {len(sorted_subs) - 30} more.\n")

    ensure_dirs()
    out_path = os.path.abspath(os.path.join(CYBER_DIR, f"subs_{sanitize_filename(domain)}_{int(time.time())}.txt"))
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(sorted_subs) + "\n")
    stdout.write(C_GRAY + " [+] " + C_WHITE + f"Saved list to: {out_path}\n\n")


def calc_shannon_entropy(data):
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    length = len(data)
    ent = 0.0
    for count in freq.values():
        p = count / length
        ent -= p * math.log2(p)
    return round(ent, 3)


def tool_fileaudit():
    stdout.write(C_GRAY + " [fileaudit] " + C_WHITE + "File path: " + C_BWHITE)
    path = resolve_user_path(input())
    if not path or not os.path.isfile(path):
        stdout.write(C_GRAY + " [!] " + C_WHITE + "File not found.\n")
        return

    md5_h = hashlib.md5()
    sha1_h = hashlib.sha1()
    sha256_h = hashlib.sha256()
    sample = bytearray()
    max_sample_bytes = 262144

    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                md5_h.update(chunk)
                sha1_h.update(chunk)
                sha256_h.update(chunk)
                if len(sample) < max_sample_bytes:
                    sample.extend(chunk[: max_sample_bytes - len(sample)])
    except Exception as e:
        stdout.write(C_GRAY + " [!] " + C_WHITE + f"Error reading file: {e}\n")
        return

    size_bytes = os.path.getsize(path)
    entropy = calc_shannon_entropy(sample)
    nature = "High entropy (compressed/encrypted/random)" if entropy >= 7.2 else "Normal/structured data"
    scope_note = "full file" if size_bytes <= max_sample_bytes else f"first {max_sample_bytes} bytes"

    stdout.write("\n" + C_BWHITE + " --- File Forensic & Integrity Audit ---\n")
    stdout.write(f" {C_WHITE}Size     : {C_BWHITE}{size_bytes} bytes\n")
    stdout.write(f" {C_WHITE}MD5      : {C_GRAY}{md5_h.hexdigest()}\n")
    stdout.write(f" {C_WHITE}SHA1     : {C_GRAY}{sha1_h.hexdigest()}\n")
    stdout.write(f" {C_WHITE}SHA256   : {C_BWHITE}{sha256_h.hexdigest()}\n")
    stdout.write(f" {C_WHITE}Entropy  : {C_BWHITE}{entropy} / 8.0 ({scope_note}) {C_GRAY}({nature})\n\n")


# ================= 5. Button 12: WebGrab (10 GitHub Proxies Auto + Base & Top 15 Local Code) =================

def resolve_telegram_chat_id(bot_token, explicit_chat_id="", proxy_url=""):
    if explicit_chat_id.strip():
        return explicit_chat_id.strip()
    proxies = build_proxy_dict(proxy_url)
    try:
        resp = requests.get(
            f"https://api.telegram.org/bot{bot_token}/getUpdates",
            proxies=proxies,
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        if not data.get("ok"):
            stdout.write(C_GRAY + f" [!] Telegram getUpdates failed: {data.get('description', 'unknown')}\n")
            return ""
        results = data.get("result") or []
        for item in reversed(results):
            msg = (
                item.get("message")
                or item.get("edited_message")
                or item.get("channel_post")
                or item.get("callback_query", {}).get("message")
                or {}
            )
            chat = msg.get("chat") or {}
            if chat.get("id") is not None:
                return str(chat["id"])
    except Exception as e:
        stdout.write(C_GRAY + f" [!] getUpdates error: {e}\n")
    return ""


def send_telegram_text(bot_token, chat_id, text, proxy_list=None):
    proxy_candidates = list(proxy_list) if proxy_list else [""]
    for p_url in proxy_candidates:
        proxies = build_proxy_dict(p_url)
        try:
            r = requests.post(
                f"https://api.telegram.org/bot{bot_token}/sendMessage",
                data={"chat_id": chat_id, "text": text[:4000]},
                proxies=proxies,
                timeout=20,
            )
            res_json = r.json() if r.content else {}
            if r.ok and res_json.get("ok"):
                return True, p_url
            desc = res_json.get("description", r.text)
            stdout.write(C_GRAY + f" [!] Telegram text failed via {p_url or 'direct'}: {desc}\n")
        except Exception as e:
            stdout.write(C_GRAY + f" [!] Telegram text exception via {p_url or 'direct'}: {type(e).__name__}\n")
    return False, ""


def send_telegram_file(bot_token, chat_id, file_path, caption="", proxy_list=None):
    if not os.path.isfile(file_path):
        stdout.write(C_GRAY + f" [!] File missing on disk: {file_path}\n")
        return False

    file_size = os.path.getsize(file_path)
    if file_size == 0:
        stdout.write(C_GRAY + f" [!] Skip empty file (0B): {os.path.basename(file_path)}\n")
        return False

    if file_size > 50 * 1024 * 1024:
        stdout.write(C_GRAY + f" [!] File exceeds 50MB Telegram limit: {os.path.basename(file_path)}\n")
        return False

    proxy_candidates = list(proxy_list) if proxy_list else [""]
    for p_url in proxy_candidates:
        proxies = build_proxy_dict(p_url)
        try:
            with open(file_path, "rb") as f:
                r = requests.post(
                    f"https://api.telegram.org/bot{bot_token}/sendDocument",
                    data={"chat_id": chat_id, "caption": caption[:1000]},
                    files={"document": (os.path.basename(file_path), f)},
                    proxies=proxies,
                    timeout=45,
                )
            res_json = r.json() if r.content else {}
            if r.ok and res_json.get("ok"):
                return True
            desc = res_json.get("description", r.text)
            stdout.write(C_GRAY + f" [!] Failed {os.path.basename(file_path)} via {p_url or 'direct'}: {desc}\n")
        except Exception as e:
            stdout.write(C_GRAY + f" [!] Exception {os.path.basename(file_path)} via {p_url or 'direct'}: {type(e).__name__}\n")
    return False


def extract_top_local_asset_urls(base_url, html_text, limit=15):
    parsed_base = urlparse(base_url)
    base_host = (parsed_base.hostname or "").lower()

    raw_refs = []
    for m in re.finditer(r"""<(?:script|link|img|source)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"']+)["']""", html_text, flags=re.IGNORECASE):
        raw_refs.append(m.group(1).strip())

    local_urls = []
    fallback_urls = []
    seen = set()

    for ref in raw_refs:
        if not ref or ref.startswith(("data:", "javascript:", "mailto:", "#")):
            continue
        full_u = urljoin(base_url, ref)
        p = urlparse(full_u)
        if p.scheme not in ("http", "https") or not p.netloc:
            continue
        clean_u = full_u.split("#")[0]
        if clean_u in seen:
            continue
        seen.add(clean_u)

        is_local = (p.hostname or "").lower() == base_host
        is_code = clean_u.lower().endswith((".js", ".css", ".json", ".xml", ".html", ".htm", ".mjs", ".ts", ".svg"))

        if is_local and is_code:
            local_urls.append(clean_u)
        elif is_local:
            local_urls.append(clean_u)
        elif is_code:
            fallback_urls.append(clean_u)

    ordered = local_urls + fallback_urls
    return ordered[:limit]


def tool_webgrab():
    ensure_dirs()

    stdout.write(
        C_GRAY + " [webgrab] " + C_WHITE +
        "Want to add a Telegram Bot Token to receive results, codes & files? (Enter token or press Enter to skip): " + C_BWHITE
    )
    bot_token = input().strip()

    chat_id = ""
    working_proxies = []

    if bot_token:
        candidates = fetch_github_proxies(prefer_us=True, max_total=400)
        working_proxies = find_working_telegram_proxies(bot_token, candidates, max_check=120, max_workers=16)

        if working_proxies:
            stdout.write(C_GRAY + " [+] " + C_BWHITE + f"Selected active proxy: {working_proxies[0]}\n")
        else:
            stdout.write(C_GRAY + " [!] " + C_WHITE + "No working proxy found from GitHub sources (trying direct fallback).\n")
            working_proxies = [""]

        stdout.write(C_GRAY + " [webgrab] " + C_WHITE + "Telegram Chat ID (press Enter to auto-detect): " + C_BWHITE)
        raw_cid = input().strip()
        chat_id = resolve_telegram_chat_id(bot_token, raw_cid, proxy_url=working_proxies[0])
        if chat_id:
            stdout.write(C_GRAY + " [+] " + C_WHITE + f"Telegram target ready (chat_id: {chat_id}).\n")
        else:
            stdout.write(C_GRAY + " [!] " + C_WHITE + "Could not auto-detect chat_id (send /start to your bot first). Saving locally.\n")
            bot_token = ""

    stdout.write(C_GRAY + " [webgrab] " + C_WHITE + "Website URL: " + C_BWHITE)
    raw_url = input().strip()
    if not raw_url:
        stdout.write(C_GRAY + " [!] " + C_WHITE + "URL cannot be empty.\n")
        return

    target_url = raw_url if raw_url.startswith(("http://", "https://")) else f"https://{raw_url}"
    parsed = urlparse(target_url)
    if not parsed.netloc:
        stdout.write(C_GRAY + " [!] " + C_WHITE + "Invalid URL.\n")
        return

    session_dir = os.path.abspath(
        os.path.join(WEBGRAB_DIR, f"{sanitize_filename(parsed.netloc, fallback='site')}_{int(time.time())}")
    )
    code_dir = os.path.join(session_dir, "local_codes")
    os.makedirs(code_dir, exist_ok=True)

    headers = {
        "User-Agent": "Mozilla/5.0 (Linux; Android 14) 3S-WebGrab/1.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    stdout.write(C_GRAY + " [*] " + C_WHITE + f"Fetching base code from {target_url}...\n")
    try:
        resp = requests.get(target_url, headers=headers, timeout=25, allow_redirects=True)
        resp.raise_for_status()
    except Exception as e:
        stdout.write(C_GRAY + " [!] " + C_WHITE + f"Failed to fetch website: {e}\n")
        return

    final_url = resp.url
    base_html_path = os.path.join(session_dir, "base_index.html")
    with open(base_html_path, "wb") as f:
        f.write(resp.content)

    html_text = resp.text
    asset_urls = extract_top_local_asset_urls(final_url, html_text, limit=15)

    stdout.write(C_GRAY + " [+] " + C_BWHITE + f"Base code saved: {base_html_path} ({len(resp.content)} bytes)\n")
    stdout.write(C_GRAY + " [*] " + C_WHITE + f"Fetching top {len(asset_urls)} real & active local/page codes...\n\n")

    grabbed_files = []
    for idx, a_url in enumerate(asset_urls, start=1):
        try:
            ar = requests.get(a_url, headers=headers, timeout=20, allow_redirects=True)
            ar.raise_for_status()
            content = ar.content
            if not content:
                continue

            u_path = urlparse(ar.url).path
            ext = os.path.splitext(u_path)[1].lower()
            if not ext or len(ext) > 6:
                ctype = (ar.headers.get("Content-Type") or "").lower()
                if "javascript" in ctype:
                    ext = ".js"
                elif "css" in ctype:
                    ext = ".css"
                elif "json" in ctype:
                    ext = ".json"
                elif "html" in ctype:
                    ext = ".html"
                else:
                    ext = ".bin"

            stem = sanitize_filename(os.path.splitext(os.path.basename(u_path))[0] or f"code_{idx}", fallback=f"code_{idx}")
            save_name = f"{idx:02d}_{stem}{ext}"
            out_path = safe_join(code_dir, save_name)
            with open(out_path, "wb") as af:
                af.write(content)

            grabbed_files.append({
                "index": idx,
                "url": ar.url,
                "file": save_name,
                "path": os.path.abspath(out_path),
                "bytes": len(content),
                "status": ar.status_code,
            })
            stdout.write(f" {C_BWHITE}[{idx:02d}/15]{C_WHITE} {save_name} {C_GRAY}({len(content)}B) <- {ar.url}\n")
        except Exception as e:
            stdout.write(f" {C_GRAY}[{idx:02d}/15] SKIP ({type(e).__name__}) <- {a_url}\n")

    summary_path = os.path.join(session_dir, "grab_summary.json")
    with open(summary_path, "w", encoding="utf-8") as sf:
        json.dump({
            "target_url": target_url,
            "final_url": final_url,
            "status_code": resp.status_code,
            "base_code_file": os.path.abspath(base_html_path),
            "active_codes_count": len(grabbed_files),
            "codes": grabbed_files,
        }, sf, indent=2, ensure_ascii=False)

    stdout.write("\n" + C_GRAY + " [+] " + C_BWHITE + f"Grabbed {len(grabbed_files)} real active code file(s) -> {session_dir}\n")

    if bot_token and chat_id:
        stdout.write(C_GRAY + " [*] " + C_WHITE + "Sending results, base code & grabbed files to Telegram Bot via GitHub proxy...\n")
        summary_msg = (
            f"3S WebGrab Report\n"
            f"URL: {final_url}\n"
            f"Status: {resp.status_code}\n"
            f"Active Codes Grabbed: {len(grabbed_files)}/15\n"
            f"Saved Dir: {session_dir}"
        )
        msg_ok, active_proxy = send_telegram_text(bot_token, chat_id, summary_msg, proxy_list=working_proxies)
        if not msg_ok:
            stdout.write(C_GRAY + " [!] " + C_WHITE + "Stopping Telegram upload because summary message failed.\n")
        else:
            if active_proxy and active_proxy in working_proxies:
                working_proxies.remove(active_proxy)
                working_proxies.insert(0, active_proxy)

            sent_count = 0
            failed_count = 0

            for f_path, cap in [
                (base_html_path, "Base code (index.html)"),
                (summary_path, "Grab summary JSON"),
            ]:
                if send_telegram_file(bot_token, chat_id, f_path, caption=cap, proxy_list=working_proxies):
                    sent_count += 1
                else:
                    failed_count += 1

            for gf in grabbed_files:
                if send_telegram_file(
                    bot_token,
                    chat_id,
                    gf["path"],
                    caption=f"Code #{gf['index']}: {gf['url']}",
                    proxy_list=working_proxies,
                ):
                    sent_count += 1
                else:
                    failed_count += 1

            stdout.write(
                C_GRAY + " [+] " + C_BWHITE +
                f"Telegram upload finished: {sent_count} sent, {failed_count} failed.\n"
            )

    stdout.write("\n")


# ================= Console =================

MENU_ITEMS = [
    ("1", "research", "Search GitHub, filter & download ZIP"),
    ("2", "unlock", "Unlock archive (libs, patterns, threads)"),
    ("3", "clear", "Clear screen"),
    ("4", "exit", "Exit console"),
    ("5", "files", "View unlocked, downloaded, cyber & webgrab items"),
    ("6", "config", "Manage saved settings"),
    ("7", "ddos", "Prompt permission & run open/close HTTP cycles"),
    ("8", "secscan", "HTTP security headers & TLS audit"),
    ("9", "portscan", "TCP port & service banner probe"),
    ("10", "subenum", "Subdomain enumeration via CT logs"),
    ("11", "fileaudit", "File hashes & Shannon entropy audit"),
    ("12", "webgrab", "Bot token + 10 GitHub proxies + base & top 15 local codes"),
]


def print_menu():
    divider = C_GRAY + "----------------------------------------\n"
    stdout.write("\n")
    stdout.write(C_BWHITE + " 3S CONSOLE (Termux Ready)\n" if IS_TERMUX else C_BWHITE + " 3S CONSOLE\n")
    stdout.write(divider)
    for num, cmd_name, desc in MENU_ITEMS:
        stdout.write(f" {C_BWHITE}{num:>2}. {cmd_name:<9}{C_GRAY}: {C_WHITE}{desc}\n")
    stdout.write(divider + "\n")


def command_loop():
    while True:
        stdout.write(
            C_GRAY + "╔═══[" + C_BWHITE + "root" + C_GRAY + "@" + C_BWHITE + "3S" + C_GRAY + "]\n"
            + "╚══" + C_BWHITE + "> " + C_WHITE
        )
        try:
            cmd = input().strip().lower()
        except KeyboardInterrupt:
            stdout.write("\n")
            break

        if not cmd:
            continue
        if cmd in ("1", "research"):
            tool_research()
        elif cmd in ("2", "unlock"):
            tool_unlock()
        elif cmd in ("3", "clear", "cls"):
            clear()
            print_menu()
        elif cmd in ("4", "exit"):
            break
        elif cmd in ("5", "files"):
            tool_files()
        elif cmd in ("6", "config"):
            tool_config()
        elif cmd in ("7", "ddos"):
            tool_ddos()
        elif cmd in ("8", "secscan"):
            tool_secscan()
        elif cmd in ("9", "portscan"):
            tool_portscan()
        elif cmd in ("10", "subenum"):
            tool_subenum()
        elif cmd in ("11", "fileaudit"):
            tool_fileaudit()
        elif cmd in ("12", "webgrab"):
            tool_webgrab()
        else:
            stdout.write(C_GRAY + " [!] " + C_WHITE + "Unknown option. Enter 1-12.\n")


if __name__ == "__main__":
    init(autoreset=True, strip=False)
    ensure_dirs()
    clear()
    print_menu()
    command_loop()
