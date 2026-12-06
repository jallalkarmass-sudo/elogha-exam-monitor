"""Moniteur autonome 24/24h de la session d'examen Elogha (UAE).

Interroge périodiquement :
  GET https://elogha-sup.uae.ac.ma/student/exam-session/active
et envoie immédiatement une alerte (Email SMTP + Push ntfy optionnel + Alerte Windows)
dès qu'une session d'examen devient active (`session != null`).
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import logging
import os
import smtplib
import ssl
import sys
import threading
import time
import webbrowser
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import certifi
import requests
from dotenv import load_dotenv

try:
    import truststore

    truststore.inject_into_ssl()
except Exception:
    pass

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
CERTS_DIR = BASE_DIR / "certs"
HARICA_INTERMEDIATE = CERTS_DIR / "harica_geant_tls_e1.pem"
CA_BUNDLE_FILE = DATA_DIR / "ca_bundle.pem"
COOKIES_FILE = DATA_DIR / "cookies.json"
STATE_FILE = DATA_DIR / "state.json"
LOG_FILE = DATA_DIR / "monitor.log"

DATA_DIR.mkdir(parents=True, exist_ok=True)


def get_ca_bundle_path() -> str:
    """Build combined CA bundle (certifi + official HARICA GEANT intermediate) for strict TLS on Linux & Windows."""
    if HARICA_INTERMEDIATE.exists():
        try:
            combined = Path(certifi.where()).read_bytes() + b"\n" + HARICA_INTERMEDIATE.read_bytes()
            if not CA_BUNDLE_FILE.exists() or CA_BUNDLE_FILE.read_bytes() != combined:
                CA_BUNDLE_FILE.write_bytes(combined)
            return str(CA_BUNDLE_FILE)
        except Exception:
            pass
    return certifi.where()


def setup_logging(quiet: bool = False) -> logging.Logger:
    logger = logging.getLogger("elogha_monitor")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")

    fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    if not quiet:
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        logger.addHandler(sh)
    return logger


def load_config() -> Dict[str, Any]:
    load_dotenv(BASE_DIR / ".env", override=True)
    return {
        "page_url": os.environ.get("ELOGHA_PAGE_URL", "https://elogha-sup.uae.ac.ma/apprentissage/lang/ang").strip(),
        "exam_api": os.environ.get("ELOGHA_EXAM_API", "https://elogha-sup.uae.ac.ma/student/exam-session/active").strip(),
        "interval_seconds": max(15, int(float(os.environ.get("CHECK_INTERVAL_SECONDS", "60") or "60"))),
        "alert_email_to": os.environ.get("ALERT_EMAIL_TO", "").strip(),
        "smtp_host": os.environ.get("SMTP_HOST", "smtp.gmail.com").strip(),
        "smtp_port": int(os.environ.get("SMTP_PORT", "465") or "465"),
        "smtp_use_ssl": os.environ.get("SMTP_USE_SSL", "true").strip().lower() in ("1", "true", "yes", "oui"),
        "smtp_user": os.environ.get("SMTP_USER", "").strip(),
        "smtp_password": os.environ.get("SMTP_PASSWORD", "").replace(" ", "").strip(),
        "ntfy_topic": os.environ.get("NTFY_TOPIC", "").strip(),
        "windows_popup": os.environ.get("WINDOWS_POPUP_ALERT", "true").strip().lower() in ("1", "true", "yes", "oui"),
        "windows_sound": os.environ.get("WINDOWS_SOUND_ALERT", "true").strip().lower() in ("1", "true", "yes", "oui"),
        "manual_cookie": os.environ.get("ELOGHA_MANUAL_COOKIE", "").strip(),
        "cookies_json_env": os.environ.get("ELOGHA_COOKIES_JSON", "").strip(),
    }


def sync_cookies_from_env(cfg: Dict[str, Any], state: Dict[str, Any], log: logging.Logger) -> None:
    """In GitHub Actions: reconcile ELOGHA_COOKIES_JSON secret with cached data/cookies.json.
    If the secret changed (user re-authenticated), overwrite cache with fresh secret cookies;
    otherwise keep the cached cookies (which include Laravel's latest Set-Cookie keep-alive)."""
    raw_env = cfg.get("cookies_json_env", "")
    if not raw_env:
        return
    secret_hash = hashlib.sha256(raw_env.encode("utf-8")).hexdigest()[:16]
    if state.get("cookies_secret_hash") != secret_hash or not COOKIES_FILE.exists():
        try:
            parsed = json.loads(raw_env)
            if isinstance(parsed, dict) and isinstance(parsed.get("cookies"), list):
                DATA_DIR.mkdir(parents=True, exist_ok=True)
                COOKIES_FILE.write_text(json.dumps(parsed, indent=2, ensure_ascii=False), encoding="utf-8")
                state["cookies_secret_hash"] = secret_hash
                state["expired_notified"] = False
                save_state(state)
                log.info("Cookies chargés depuis le secret ELOGHA_COOKIES_JSON (%d cookies).", len(parsed["cookies"]))
        except Exception as exc:
            log.error("Secret ELOGHA_COOKIES_JSON invalide : %s", exc)


def load_state() -> Dict[str, Any]:
    if STATE_FILE.exists():
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {"last_alerted_session_key": None, "expired_notified": False}


def save_state(state: Dict[str, Any]) -> None:
    tmp = STATE_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(STATE_FILE)


def session_fingerprint(session_obj: Any) -> str:
    if isinstance(session_obj, dict):
        for k in ("id", "uuid", "code", "session_id", "exam_id"):
            if session_obj.get(k) is not None:
                return f"{k}:{session_obj[k]}"
    raw = json.dumps(session_obj, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def build_http_session(cfg: Dict[str, Any]) -> Tuple[requests.Session, float]:
    sess = requests.Session()
    sess.verify = get_ca_bundle_path()
    sess.headers.update(
        {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "Referer": cfg["page_url"],
        }
    )
    mtime = 0.0
    if COOKIES_FILE.exists():
        try:
            mtime = COOKIES_FILE.stat().st_mtime
            raw = json.loads(COOKIES_FILE.read_text(encoding="utf-8"))
            for c in raw.get("cookies", []):
                if c.get("name") and c.get("value") is not None:
                    sess.cookies.set(
                        c["name"],
                        c["value"],
                        domain=(c.get("domain") or "elogha-sup.uae.ac.ma").lstrip("."),
                        path=c.get("path", "/"),
                    )
        except Exception:
            pass
    elif cfg["manual_cookie"]:
        # Accept either full "Cookie: a=b; c=d" header or raw eloghasup_session value
        raw_c = cfg["manual_cookie"]
        if "=" in raw_c:
            for part in raw_c.split(";"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    sess.cookies.set(k.strip(), v.strip(), domain="elogha-sup.uae.ac.ma", path="/")
        else:
            sess.cookies.set("eloghasup_session", raw_c, domain="elogha-sup.uae.ac.ma", path="/")
    return sess, mtime


def persist_updated_cookies(sess: requests.Session) -> None:
    """Persist refreshed Laravel cookies (sliding keep-alive) to data/cookies.json."""
    items = []
    for c in sess.cookies:
        if "elogha-sup.uae.ac.ma" in (c.domain or ""):
            items.append(
                {
                    "name": c.name,
                    "value": c.value,
                    "domain": c.domain.lstrip("."),
                    "path": c.path or "/",
                }
            )
    if not items:
        return
    saved = {"saved_at": datetime.now().isoformat(timespec="seconds"), "cookies": items}
    tmp = COOKIES_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(saved, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(COOKIES_FILE)


# ─── Notification Channels ─────────────────────────────────────────────────────

def send_email_alert(cfg: Dict[str, Any], subject: str, body_text: str, body_html: str, log: logging.Logger) -> bool:
    if not cfg["smtp_user"] or not cfg["smtp_password"] or not cfg["alert_email_to"]:
        log.warning("SMTP non configuré dans .env (SMTP_USER / SMTP_PASSWORD vides) — email ignoré.")
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"Elogha Exam Monitor <{cfg['smtp_user']}>"
    msg["To"] = cfg["alert_email_to"]
    msg.set_content(body_text)
    msg.add_alternative(body_html, subtype="html")

    try:
        ctx = ssl.create_default_context()
        if cfg["smtp_use_ssl"]:
            with smtplib.SMTP_SSL(cfg["smtp_host"], cfg["smtp_port"], timeout=20, context=ctx) as server:
                server.login(cfg["smtp_user"], cfg["smtp_password"])
                server.send_message(msg)
        else:
            with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=20) as server:
                server.ehlo()
                server.starttls(context=ctx)
                server.ehlo()
                server.login(cfg["smtp_user"], cfg["smtp_password"])
                server.send_message(msg)
        log.info("Email envoyé avec succès.")
        return True
    except Exception as exc:
        log.error("Échec envoi email SMTP : %s", exc)
        return False


def send_ntfy_alert(cfg: Dict[str, Any], title: str, message: str, click_url: str, log: logging.Logger) -> bool:
    topic = cfg.get("ntfy_topic", "").strip()
    if not topic:
        return False
    try:
        r = requests.post(
            f"https://ntfy.sh/{topic}",
            data=message.encode("utf-8"),
            headers={
                "Title": title.encode("ascii", errors="ignore").decode("ascii") or "Alerte Elogha",
                "Priority": "urgent",
                "Tags": "rotating_light,mortar_board",
                "Click": click_url,
            },
            timeout=15,
        )
        r.raise_for_status()
        log.info("Notification push ntfy envoyée (canal %s).", topic)
        return True
    except Exception as exc:
        log.error("Échec notification ntfy : %s", exc)
        return False


def trigger_windows_local_alert(cfg: Dict[str, Any], title: str, message: str, open_url: Optional[str] = None) -> None:
    if sys.platform != "win32":
        return

    if cfg.get("windows_sound", True):
        def _beep() -> None:
            try:
                import winsound

                for freq, dur in [(880, 180), (1100, 180), (1320, 280)]:
                    winsound.Beep(freq, dur)
                    time.sleep(0.06)
            except Exception:
                pass

        threading.Thread(target=_beep, daemon=True).start()

    if cfg.get("windows_popup", True):
        def _popup() -> None:
            try:
                MB_OKCANCEL = 0x00000001
                MB_ICONEXCLAMATION = 0x00000030
                MB_SYSTEMMODAL = 0x00001000
                IDOK = 1
                res = ctypes.windll.user32.MessageBoxW(
                    0,
                    message,
                    title,
                    (MB_OKCANCEL if open_url else 0) | MB_ICONEXCLAMATION | MB_SYSTEMMODAL,
                )
                if open_url and res == IDOK:
                    webbrowser.open(open_url)
            except Exception:
                pass

        threading.Thread(target=_popup, daemon=True).start()


def dispatch_exam_alert(cfg: Dict[str, Any], session_obj: Any, log: logging.Logger, is_test: bool = False) -> None:
    now_str = datetime.now().strftime("%d/%m/%Y à %H:%M:%S")
    pretty_json = json.dumps(session_obj, indent=2, ensure_ascii=False)
    prefix = "[TEST] " if is_test else ""

    subject = f"{prefix}🚨 Session d'examen Elogha OUVERTE — Rejoignez maintenant !"
    body_text = (
        f"{prefix}Une session d'examen vient d'être détectée sur Elogha (UAE) !\n\n"
        f"Heure de détection : {now_str}\n"
        f"Lien direct pour rejoindre : {cfg['page_url']}\n\n"
        f"Détails renvoyés par la plateforme :\n{pretty_json}\n"
    )
    body_html = f"""
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:600px;margin:0 auto;padding:20px;border:1px solid #e2e8f0;border-radius:12px;">
      <h2 style="color:#0284c7;margin-top:0;">{prefix}🚨 Session d'examen Elogha disponible !</h2>
      <p>Une session d'examen active a été détectée le <strong>{now_str}</strong> sur votre espace Elogha.</p>
      <p style="margin:22px 0;">
        <a href="{cfg['page_url']}" style="background:#2563eb;color:#ffffff;padding:12px 22px;border-radius:8px;text-decoration:none;font-weight:bold;">
          👉 Rejoindre la session d'examen
        </a>
      </p>
      <p style="font-size:13px;color:#475569;">Détails détectés :</p>
      <pre style="background:#f8fafc;padding:12px;border-radius:8px;border:1px solid #cbd5e1;font-size:12px;overflow:auto;">{pretty_json}</pre>
    </div>
    """

    send_email_alert(cfg, subject, body_text, body_html, log)
    send_ntfy_alert(
        cfg,
        f"{prefix}Session d'examen Elogha OUVERTE !",
        f"Détectée le {now_str}. Cliquez pour ouvrir {cfg['page_url']}",
        cfg["page_url"],
        log,
    )
    trigger_windows_local_alert(
        cfg,
        f"{prefix}Session d'examen Elogha OUVERTE !",
        f"Une session d'examen a été détectée ({now_str}).\n\nCliquez sur OK pour ouvrir Elogha maintenant :\n{cfg['page_url']}",
        open_url=cfg["page_url"],
    )


def dispatch_session_expired_alert(cfg: Dict[str, Any], log: logging.Logger) -> None:
    now_str = datetime.now().strftime("%d/%m/%Y à %H:%M:%S")
    subject = "⚠️ Moniteur Elogha : session expirée — reconnexion requise"
    body_text = (
        f"Votre session Elogha a expiré le {now_str}.\n"
        f"Relancez 1_Connecter_Elogha.bat sur votre PC pour renouveler la session et reprendre la surveillance 24/24h.\n"
    )
    body_html = f"""
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px;padding:18px;border:1px solid #fde68a;background:#fffbeb;border-radius:10px;">
      <h3 style="color:#b45309;margin-top:0;">⚠️ Session Elogha expirée ({now_str})</h3>
      <p>La plateforme demande une reconnexion Google SSO.</p>
      <p>Double-cliquez sur <strong><code>1_Connecter_Elogha.bat</code></strong> pour vous reconnecter (la surveillance reprendra automatiquement sans redémarrer).</p>
    </div>
    """
    send_email_alert(cfg, subject, body_text, body_html, log)
    send_ntfy_alert(
        cfg,
        "Session Elogha expiree",
        f"Relancez 1_Connecter_Elogha.bat pour renouveler la surveillance ({now_str}).",
        cfg["page_url"],
        log,
    )
    trigger_windows_local_alert(
        cfg,
        "Moniteur Elogha — Session expirée",
        "Votre session Elogha a expiré.\nDouble-cliquez sur 1_Connecter_Elogha.bat pour vous reconnecter.",
        open_url=None,
    )


def dispatch_status_test_email(
    cfg: Dict[str, Any],
    status_kind: str,
    session_obj: Any,
    log: logging.Logger,
) -> bool:
    """Envoie un email test contenant le VRAI statut actuel de la fenêtre 'Session d'examen'."""
    now_str = datetime.now().strftime("%d/%m/%Y à %H:%M:%S")
    if status_kind == "exam_detected" and session_obj:
        pretty_json = json.dumps(session_obj, indent=2, ensure_ascii=False)
        subject = "[TEST Elogha] 🚨 Examen DISPONIBLE maintenant !"
        dialog_msg = "Une session d'examen est actuellement OUVERTE pour votre groupe !"
        accent = "#16a34a"
        extra_text = f"\nDétails de la session :\n{pretty_json}\n"
        extra_html = f'<pre style="background:#f8fafc;padding:12px;border-radius:8px;border:1px solid #cbd5e1;font-size:12px;overflow:auto;">{pretty_json}</pre>'
    elif status_kind == "no_exam":
        subject = "[TEST Elogha] Statut actuel : Pas d'examen pour l'instant"
        dialog_msg = "Pas d'examen pour l'instant — Votre tuteur n'a pas encore lancé de session pour votre groupe."
        accent = "#0284c7"
        extra_text = "\nRéponse API : {\"session\": null}\n"
        extra_html = '<p style="font-size:13px;color:#475569;">Réponse API vérifiée en direct : <code>{"session": null}</code></p>'
    else:
        subject = "[TEST Elogha] Email SMTP OK — Session Elogha à connecter"
        dialog_msg = "L'envoi d'email fonctionne, mais votre session Elogha n'est pas encore enregistrée (lancez 1_Connecter_Elogha.bat)."
        accent = "#d97706"
        extra_text = ""
        extra_html = ""

    body_text = (
        f"Test de vérification en direct — Elogha Exam Monitor\n\n"
        f"Heure de vérification : {now_str}\n"
        f"Fenêtre « Session d'examen » : {dialog_msg}\n"
        f"Lien : {cfg['page_url']}\n"
        f"{extra_text}"
    )
    body_html = f"""
    <div style="font-family:Segoe UI,Arial,sans-serif;max-width:600px;margin:0 auto;padding:20px;border:1px solid #e2e8f0;border-radius:12px;">
      <h2 style="color:{accent};margin-top:0;">Vérification en direct — Session d'examen Elogha</h2>
      <p><strong>Heure :</strong> {now_str}</p>
      <div style="padding:14px 16px;border-radius:10px;background:#f8fafc;border-left:4px solid {accent};margin:14px 0;">
        <strong>Affichage actuel de la fenêtre de dialogue :</strong><br/>
        {dialog_msg}
      </div>
      {extra_html}
      <p style="margin-top:18px;">
        <a href="{cfg['page_url']}" style="background:#2563eb;color:#ffffff;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:bold;">
          Ouvrir Elogha
        </a>
      </p>
    </div>
    """
    ok_email = send_email_alert(cfg, subject, body_text, body_html, log)
    send_ntfy_alert(cfg, subject, f"{dialog_msg} ({now_str})", cfg["page_url"], log)
    trigger_windows_local_alert(cfg, subject, f"{dialog_msg}\n\nVérifié le {now_str}", open_url=cfg["page_url"])
    return ok_email


# ─── Check Cycle ───────────────────────────────────────────────────────────────

def check_once(
    sess: requests.Session,
    cfg: Dict[str, Any],
    state: Dict[str, Any],
    log: logging.Logger,
) -> str:
    """Returns: 'no_exam' | 'exam_detected' | 'expired' | 'error'"""
    try:
        r = sess.get(cfg["exam_api"], timeout=15, allow_redirects=False)
    except Exception as exc:
        log.warning("Erreur réseau temporaire : %s", exc)
        return "error"

    if r.status_code in (401, 403, 302, 419):
        log.warning("Session non authentifiée ou expirée (HTTP %s). Lancez 1_Connecter_Elogha.bat.", r.status_code)
        if not state.get("expired_notified"):
            state["expired_notified"] = True
            save_state(state)
            dispatch_session_expired_alert(cfg, log)
        return "expired"

    if r.status_code != 200:
        log.warning("Réponse inattendue HTTP %s : %s", r.status_code, r.text[:160])
        return "error"

    # Keep cookies updated on disk when Laravel refreshes session lifetime
    if r.headers.get("Set-Cookie") and COOKIES_FILE.exists():
        try:
            persist_updated_cookies(sess)
        except Exception:
            pass

    try:
        payload = r.json()
    except Exception:
        log.warning("Réponse non-JSON reçue (session peut-être expirée).")
        return "error"

    if state.get("expired_notified"):
        state["expired_notified"] = False
        save_state(state)

    session_obj = payload.get("session") if isinstance(payload, dict) else None
    if not session_obj:
        if state.get("last_alerted_session_key") is not None:
            log.info("La session précédente est terminée — réarmement pour le prochain examen.")
            state["last_alerted_session_key"] = None
            save_state(state)
        log.info("OK — Pas d'examen pour l'instant (session=null).")
        return "no_exam"

    fp = session_fingerprint(session_obj)
    if state.get("last_alerted_session_key") == fp:
        log.info("Session d'examen toujours active (%s) — alerte déjà envoyée.", fp)
        return "exam_detected"

    log.warning("🚨 SESSION D'EXAMEN DÉTECTÉE (%s) : %s", fp, json.dumps(session_obj, ensure_ascii=False)[:300])
    state["last_alerted_session_key"] = fp
    save_state(state)
    dispatch_exam_alert(cfg, session_obj, log, is_test=False)
    return "exam_detected"


def main() -> int:
    parser = argparse.ArgumentParser(description="Surveillance 24/24h des sessions d'examen Elogha (UAE)")
    parser.add_argument("--once", action="store_true", help="Effectue une seule vérification puis quitte.")
    parser.add_argument("--test-alert", action="store_true", help="Envoie une alerte de test immédiate (email + ntfy + Windows).")
    parser.add_argument("--quiet", action="store_true", help="Journal uniquement dans data/monitor.log (mode arrière-plan).")
    args = parser.parse_args()

    log = setup_logging(quiet=args.quiet)
    cfg = load_config()
    state = load_state()
    sync_cookies_from_env(cfg, state, log)

    if args.test_alert:
        log.info("Vérification en direct de Elogha + envoi d'un email test...")
        sess, _ = build_http_session(cfg)
        status_kind = "expired"
        session_obj = None
        if COOKIES_FILE.exists() or cfg["manual_cookie"]:
            try:
                r = sess.get(cfg["exam_api"], timeout=15, allow_redirects=False)
                if r.status_code == 200:
                    payload = r.json()
                    session_obj = payload.get("session") if isinstance(payload, dict) else None
                    status_kind = "exam_detected" if session_obj else "no_exam"
                    log.info("Statut réel lu sur Elogha : %s (%s)", status_kind, payload)
                else:
                    log.warning("Session Elogha expirée ou absente (HTTP %s).", r.status_code)
            except Exception as exc:
                log.warning("Impossible de lire le statut Elogha : %s", exc)
        else:
            log.warning("Aucune session enregistrée (lancez 1_Connecter_Elogha.bat).")

        dispatch_status_test_email(cfg, status_kind, session_obj, log)
        time.sleep(1.5)
        return 0

    sess, loaded_mtime = build_http_session(cfg)

    if not COOKIES_FILE.exists() and not cfg["manual_cookie"]:
        log.warning("Aucune session enregistrée ! Lancez d'abord 1_Connecter_Elogha.bat.")

    log.info(
        "Démarrage surveillance 24/24h -> %s (toutes les %ss | SMTP: %s | ntfy: %s)",
        cfg["exam_api"],
        cfg["interval_seconds"],
        "OK" if (cfg["smtp_user"] and cfg["smtp_password"]) else "NON CONFIGURÉ",
        "OK" if cfg["ntfy_topic"] else "inactif",
    )

    if args.once:
        if not COOKIES_FILE.exists() and not cfg["manual_cookie"]:
            log.warning("En attente de la première session (lancez 1_Connecter_Elogha.bat sur votre PC).")
            return 0
        check_once(sess, cfg, state, log)
        return 0

    try:
        while True:
            cfg = load_config()
            # Hot-reload cookies if user ran 1_Connecter_Elogha.bat while monitor runs
            if COOKIES_FILE.exists():
                cur_mtime = COOKIES_FILE.stat().st_mtime
                if cur_mtime > loaded_mtime:
                    log.info("Nouvelle session détectée dans data/cookies.json — rechargement automatique.")
                    sess, loaded_mtime = build_http_session(cfg)
                    state["expired_notified"] = False
                    save_state(state)

            if not COOKIES_FILE.exists() and not cfg["manual_cookie"]:
                time.sleep(5)
                continue

            check_once(sess, cfg, state, log)
            time.sleep(cfg["interval_seconds"])
    except KeyboardInterrupt:
        log.info("Arrêt de la surveillance demandé (Ctrl+C).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
