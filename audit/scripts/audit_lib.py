"""Framework d'audit — capture systématique des preuves HTTP.

Chaque échange est enregistré dans evidence/<ID>_<slug>.txt au format :
    en-tête de contexte + requête brute + réponse brute.
Les jetons sont tronqués dans les preuves (ils sont régénérables).
"""
import json
import math
import os
import re
import time
from datetime import datetime, timezone

import requests

BASE = os.environ.get("TARGET", "http://127.0.0.1:3000")
HERE = os.path.dirname(os.path.abspath(__file__))
EVID = os.path.normpath(os.path.join(HERE, "..", "evidence"))
RESULTS_PATH = os.path.normpath(os.path.join(HERE, "..", "results.json"))

MAX_BODY = 4000
TOKEN_RE = re.compile(r"(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*)")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slug(s):
    s = re.sub(r"[^a-zA-Z0-9]+", "_", s.lower()).strip("_")
    return s[:60]


def redact(s):
    """Tronque les JWT dans les preuves."""
    def cut(m):
        t = m.group(1)
        return t[:24] + "…[TRONQUÉ]" if len(t) > 24 else t
    return TOKEN_RE.sub(cut, s)


def raw_request(resp):
    r = resp.request
    lines = [f"{r.method} {r.url} HTTP/1.1"]
    for k, v in r.headers.items():
        if k.lower() == "authorization" and v.lower().startswith("bearer "):
            v = "Bearer " + v[7:31] + "…[TRONQUÉ]"
        lines.append(f"{k}: {v}")
    body = r.body
    if body:
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        lines.append("")
        lines.append(redact(body))
    return "\n".join(lines)


def raw_response(resp):
    lines = [f"HTTP/1.1 {resp.status_code} {resp.reason}"]
    for k, v in resp.headers.items():
        lines.append(f"{k}: {v}")
    lines.append("")
    text = resp.content.decode("utf-8", "replace")
    if len(text) > MAX_BODY:
        text = text[:MAX_BODY] + f"\n[… corps tronqué : {len(resp.content)} octets au total]"
    lines.append(redact(text))
    return "\n".join(lines)


class Audit:
    def __init__(self):
        self.results = []
        self.counter = 0

    def send(self, method, path, session=None, **kw):
        s = session or requests
        url = path if path.startswith("http") else BASE + path
        return s.request(method, url, timeout=20, **kw)

    def rec(self, test_id, title, resp, observation, account="-", verdict=None, owasp="", extra=None):
        """Enregistre une preuve et un résultat structuré."""
        self.counter += 1
        fname = f"{test_id}_{slug(title)}.txt"
        path = os.path.join(EVID, fname)
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"=== PREUVE {test_id} — {title} ===\n")
            f.write(f"Date (UTC)   : {now()}\n")
            f.write(f"Cible        : {BASE}\n")
            f.write(f"Compte       : {account}\n")
            f.write(f"Outil        : script Python (requests) — à rejouer dans Caido Replay / Burp Repeater\n")
            if owasp:
                f.write(f"Référentiel  : {owasp}\n")
            f.write(f"Observation  : {observation}\n")
            if verdict:
                f.write(f"Verdict      : {verdict}\n")
            f.write("\n--- REQUÊTE ---\n")
            f.write(raw_request(resp))
            f.write("\n\n--- RÉPONSE ---\n")
            f.write(raw_response(resp))
            f.write("\n")
        entry = {
            "id": test_id,
            "title": title,
            "evidence": fname,
            "status": resp.status_code,
            "length": len(resp.content),
            "observation": observation,
            "verdict": verdict,
            "owasp": owasp,
            "account": account,
            "ts": now(),
        }
        if extra:
            entry.update(extra)
        self.results.append(entry)
        print(f"[{test_id}] {resp.status_code} {title} -> {verdict or ''} :: {observation[:110]}")
        return entry

    def rec_raw(self, test_id, title, method, path, status, reason, headers, body,
                observation, account="-", verdict=None, owasp=""):
        """Preuve pour un échange envoyé en HTTP brut (chemins non normalisés)."""
        self.counter += 1
        fname = f"{test_id}_{slug(title)}.txt"
        with open(os.path.join(EVID, fname), "w", encoding="utf-8") as f:
            f.write(f"=== PREUVE {test_id} — {title} ===\n")
            f.write(f"Date (UTC)   : {now()}\nCible        : {BASE}\nCompte       : {account}\n")
            f.write("Outil        : client HTTP brut (chemin non normalisé) — à rejouer dans Caido/Burp\n")
            if owasp:
                f.write(f"Référentiel  : {owasp}\n")
            f.write(f"Observation  : {observation}\n")
            if verdict:
                f.write(f"Verdict      : {verdict}\n")
            f.write("\n--- REQUÊTE ---\n")
            f.write(f"{method} {path} HTTP/1.1\nHost: 127.0.0.1:3000\n")
            f.write("\n\n--- RÉPONSE ---\n")
            f.write(f"HTTP/1.1 {status} {reason}\n")
            for k, v in headers.items():
                f.write(f"{k}: {v}\n")
            f.write("\n")
            text = body.decode("utf-8", "replace")
            if len(text) > MAX_BODY:
                text = text[:MAX_BODY] + f"\n[… corps tronqué : {len(body)} octets au total]"
            f.write(redact(text) + "\n")
        entry = {"id": test_id, "title": title, "evidence": fname, "status": status,
                 "length": len(body), "observation": observation, "verdict": verdict,
                 "owasp": owasp, "account": account, "ts": now()}
        self.results.append(entry)
        print(f"[{test_id}] {status} {title} -> {verdict or ''} :: {observation[:110]}")
        return entry

    def note(self, test_id, title, observation, verdict=None, owasp="", extra=None):
        """Résultat sans échange HTTP (analyse, synthèse)."""
        entry = {"id": test_id, "title": title, "evidence": None, "observation": observation,
                 "verdict": verdict, "owasp": owasp, "ts": now()}
        if extra:
            entry.update(extra)
        self.results.append(entry)
        print(f"[{test_id}] (analyse) {title} -> {verdict or ''} :: {observation[:110]}")
        return entry

    def save(self):
        with open(RESULTS_PATH, "w", encoding="utf-8") as f:
            json.dump({"target": BASE, "generated": now(), "results": self.results}, f,
                      ensure_ascii=False, indent=2)
        print(f"\n{len(self.results)} résultats -> {RESULTS_PATH}")


def b64u(b):
    import base64
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt_parts(token):
    import base64
    parts = token.split(".")
    out = {}
    for i, name in ((0, "header"), (1, "payload")):
        if i < len(parts):
            p = parts[i] + "=" * (-len(parts[i]) % 4)
            try:
                out[name] = json.loads(base64.urlsafe_b64decode(p).decode("utf-8", "replace"))
            except Exception as e:  # noqa
                out[name] = f"<décodage impossible: {e}>"
    return out


def forge_jwt_none(payload):
    header = {"alg": "none", "typ": "JWT"}
    return b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(payload).encode()) + "."


def cvss31(av, ac, pr, ui, s, c, i, a):
    """Score de base CVSS v3.1 (formule officielle FIRST)."""
    AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    AC = {"L": 0.77, "H": 0.44}
    UI = {"N": 0.85, "R": 0.62}
    C = {"H": 0.56, "L": 0.22, "N": 0.0}
    PR = {"N": 0.85, "L": 0.62 if s == "U" else 0.68, "H": 0.27 if s == "U" else 0.5}
    iss = 1 - (1 - C[c]) * (1 - C[i]) * (1 - C[a])
    if s == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploit = 8.22 * AV[av] * AC[ac] * PR[pr] * UI[ui]
    if impact <= 0:
        return 0.0
    if s == "U":
        score = min(impact + exploit, 10)
    else:
        score = min(1.08 * (impact + exploit), 10)
    # Roundup (FIRST) : arrondi au dixième supérieur
    return math.ceil(score * 10 - 1e-9) / 10
