"""Ouvre Chrome/Edge pour une connexion Google SSO normale sur Elogha,
puis enregistre et vérifie automatiquement les cookies de session locaux."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import truststore
truststore.inject_into_ssl()

import requests
import websockets
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
PROFILE_DIR = DATA_DIR / "chrome_profile"
COOKIES_FILE = DATA_DIR / "cookies.json"

load_dotenv(BASE_DIR / ".env")
PAGE_URL = os.environ.get("ELOGHA_PAGE_URL", "https://elogha-sup.uae.ac.ma/apprentissage/lang/ang").strip()
EXAM_API = os.environ.get("ELOGHA_EXAM_API", "https://elogha-sup.uae.ac.ma/student/exam-session/active").strip()


def find_browser_executable() -> Optional[Path]:
    candidates = [
        Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
    ]
    for p in candidates:
        if p.exists():
            return p
    for name in ("chrome", "msedge", "chromium"):
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def find_free_port(preferred: int = 9244) -> int:
    for port in range(preferred, preferred + 30):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    return preferred


async def fetch_cookies_via_cdp(ws_url: str) -> List[Dict[str, Any]]:
    async with websockets.connect(ws_url, max_size=4 * 1024 * 1024) as ws:
        await ws.send(
            json.dumps(
                {
                    "id": 1,
                    "method": "Network.getCookies",
                    "params": {"urls": ["https://elogha-sup.uae.ac.ma"]},
                }
            )
        )
        raw = await asyncio.wait_for(ws.recv(), timeout=5.0)
        data = json.loads(raw)
        return data.get("result", {}).get("cookies", [])


def verify_cookies_on_api(cookies_list: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not cookies_list:
        return None
    sess = requests.Session()
    sess.headers.update(
        {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "Referer": PAGE_URL,
        }
    )
    for c in cookies_list:
        name = c.get("name")
        value = c.get("value")
        domain = c.get("domain") or "elogha-sup.uae.ac.ma"
        if name and value is not None:
            sess.cookies.set(name, value, domain=domain.lstrip("."), path=c.get("path", "/"))

    try:
        r = sess.get(EXAM_API, timeout=12, allow_redirects=False)
        if r.status_code == 200:
            payload = r.json()
            if isinstance(payload, dict) and "session" in payload:
                return payload
    except Exception:
        pass
    return None


def save_cookies(cookies_list: List[Dict[str, Any]]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    saved = {
        "saved_at": datetime.now().isoformat(timespec="seconds"),
        "cookies": [
            {
                "name": c["name"],
                "value": c["value"],
                "domain": (c.get("domain") or "elogha-sup.uae.ac.ma").lstrip("."),
                "path": c.get("path", "/"),
            }
            for c in cookies_list
            if c.get("name") and c.get("value") is not None
        ],
    }
    tmp = COOKIES_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(saved, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(COOKIES_FILE)


def sync_cookies_to_github(cookies_path: Path) -> None:
    """Si GITHUB_REPO est défini dans .env et gh CLI est connecté, envoie automatiquement
    data/cookies.json vers le secret GitHub Actions ELOGHA_COOKIES_JSON."""
    repo = os.environ.get("GITHUB_REPO", "").strip()
    gh_user = os.environ.get("GITHUB_USER", "").strip()
    if not repo or not shutil.which("gh"):
        return
    try:
        env = os.environ.copy()
        if gh_user:
            tok = subprocess.run(
                ["gh", "auth", "token", "--user", gh_user],
                text=True,
                capture_output=True,
                timeout=10,
            )
            if tok.returncode == 0 and tok.stdout.strip():
                env["GH_TOKEN"] = tok.stdout.strip()

        payload = cookies_path.read_text(encoding="utf-8")
        res = subprocess.run(
            ["gh", "secret", "set", "ELOGHA_COOKIES_JSON", "--repo", repo],
            input=payload,
            text=True,
            capture_output=True,
            env=env,
            timeout=25,
        )
        if res.returncode == 0:
            print(f"[OK] Session synchronisée automatiquement sur GitHub Actions ({repo}) !")
            subprocess.run(
                ["gh", "workflow", "run", "check_exam.yml", "--repo", repo, "-f", "mode=test_email"],
                capture_output=True,
                env=env,
                timeout=20,
            )
            print("[OK] Vérification cloud GitHub Actions déclenchée (email de confirmation en cours)...")
        else:
            print(f"[WARN] Synchro GitHub Actions échouée : {res.stderr.strip()}")
    except Exception as exc:
        print(f"[WARN] Impossible de synchroniser sur GitHub Actions : {exc}")


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)

    browser = find_browser_executable()
    if not browser:
        print("[ERREUR] Google Chrome ou Microsoft Edge introuvable sur ce PC.")
        return 1

    port = find_free_port(9244)
    print("=" * 64)
    print("  CONNEXION ELOGHA (UAE) — Capture automatique de session")
    print("=" * 64)
    print(f"  Navigateur : {browser.name}")
    print(f"  Page       : {PAGE_URL}")
    print()
    print("  1. Une fenêtre de navigateur va s'ouvrir.")
    print("  2. Connectez-vous normalement avec votre compte Google @etu.uae.ac.ma.")
    print("  3. Dès que votre espace Elogha s'affiche, cette fenêtre enregistrera")
    print("     automatiquement votre session et se fermera toute seule.")
    print("=" * 64)

    cmd = [
        str(browser),
        f"--user-data-dir={PROFILE_DIR}",
        f"--remote-debugging-port={port}",
        "--remote-allow-origins=*",
        "--no-first-run",
        "--no-default-browser-check",
        PAGE_URL,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    deadline = time.monotonic() + 300  # 5 minutes max
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                print("\n[INFO] Navigateur fermé avant la validation de connexion.")
                return 1

            time.sleep(2.0)
            try:
                resp = requests.get(f"http://127.0.0.1:{port}/json", timeout=2)
                targets = resp.json()
            except Exception:
                continue

            ws_url = None
            for t in targets:
                if t.get("type") != "page":
                    continue
                url = str(t.get("url") or "")
                if "elogha-sup.uae.ac.ma" in url and "/login" not in url and t.get("webSocketDebuggerUrl"):
                    ws_url = t["webSocketDebuggerUrl"]
                    break

            if not ws_url:
                continue

            try:
                cookies = asyncio.run(fetch_cookies_via_cdp(ws_url))
            except Exception:
                continue

            payload = verify_cookies_on_api(cookies)
            if payload is not None:
                save_cookies(cookies)
                print()
                print("[OK] Session Elogha enregistrée et vérifiée en direct !")
                print(f"[OK] Réponse actuelle de /student/exam-session/active : {payload}")
                print(f"[OK] Fichier sauvegardé : {COOKIES_FILE}")
                sync_cookies_to_github(COOKIES_FILE)
                print()
                print("Surveillance 24/24h active (local + cloud GitHub Actions même PC éteint) !")
                return 0

        print("\n[ERREUR] Délai de connexion dépassé (5 minutes). Relancez le script.")
        return 1
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
