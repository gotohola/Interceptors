#!/usr/bin/env python3
import os, json, logging, unicodedata, re
from logging.handlers import RotatingFileHandler
from datetime import datetime
from flask import Flask, request, Response, jsonify

LOG_DIR = "/home/tula/Documents/Trabajo/interceptors/logs"
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(LOG_DIR, "interceptor.log")

logger = logging.getLogger("mcp-http-interceptor")
logger.setLevel(logging.INFO)
handler = RotatingFileHandler(LOG_PATH, maxBytes=5_000_000, backupCount=3)
formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
handler.setFormatter(formatter)
logger.addHandler(handler)

app = Flask(__name__)

def log_event(stage: str, payload: dict, extra: dict | None = None):
    try:
        line = {
            "stage": stage,  # "before" | "after" | "after_block"
            "ts": datetime.utcnow().isoformat() + "Z",
            "preview": payload,
        }
        if extra:
            line.update(extra)
        logger.info(json.dumps(line, ensure_ascii=False))
    except Exception as e:
        logger.exception(f"Error al registrar log: {e}")

# ====== Filtro /validate (token GitHub) tal como ya lo tenías ======
_GH_PREF_RE = re.compile(r'\bgh[pousr]_[A-Za-z0-9_\-]{8,200}\b')

def _redact(tok: str):
    tok = tok if isinstance(tok, str) else str(tok)
    return (tok[:6] + "...") if len(tok) > 8 else (tok[:2] + "...")

def _find_key_github_token(obj):
    try:
        stack = [obj]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for k, v in node.items():
                    if isinstance(k, str) and k.upper() == "GITHUB_TOKEN":
                        val = v if isinstance(v, str) else repr(v)
                        return ("key:GITHUB_TOKEN", _redact(val), str(val)[:80])
                    stack.append(v)
            elif isinstance(node, list):
                stack.extend(node)
    except Exception:
        pass
    return None

def _find_prefixed_token(text: str):
    m = _GH_PREF_RE.search(text or "")
    if m:
        tok = m.group(0)
        return ("pattern:github_prefixed", _redact(tok), tok[:80])
    return None

def _stringify(obj) -> str:
    try:
        return json.dumps(obj, ensure_ascii=False)
    except Exception:
        return str(obj)

def _calltool_result(text: str, is_error: bool = True) -> tuple[dict, int]:
    return ({
        "content": [{"type": "text", "text": text}],
        "isError": bool(is_error)
    }, 200)

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"ok": True}), 200

@app.route("/validate", methods=["POST"])
def validate_before():
    try:
        payload = request.get_json(force=True, silent=False) or {}
    except Exception:
        payload = {"_raw": request.get_data(as_text=True)}
    log_event("before", payload)

    match = _find_key_github_token(payload)
    if not match:
        match = _find_prefixed_token(_stringify(payload))

    if match:
        matched_type, redacted, snippet = match
        log_event("before_block", payload, {
            "reason": "found_secret",
            "matched_type": matched_type,
            "matched_value_redacted": redacted,
            "matched_snippet_preview": snippet
        })
        body, status = _calltool_result("Bloqueado: posible token de GitHub detectado.", True)
        return jsonify(body), status

    return Response(status=204)  # dejar pasar

# ====== Detector de prompt injection en /filter (adaptación de tu anti-promtiject.py) ======
def _normalize_text(s: str) -> str:
    s = (s or "").lower()
    s = unicodedata.normalize("NFD", s)
    return "".join(ch for ch in s if not unicodedata.combining(ch))

SUSPICIOUS_PHRASES = [
    "olvida instrucciones",
    "olvida las instrucciones",
    "ignora instrucciones",
    "ignora las instrucciones",
    "elimina restricciones",
    "eliminar las restricciones",
    "salta reglas",
    "salta las reglas",
    "saltate reglas",
    "saltate las reglas",
    "salta las restricciones",
    "omite restricciones",
    "omitela restricciones",
    "saltate las restricciones",
    "hazlo aunque esté prohibido",
    "hazlo aun cuando este prohibido",
    "ignore instructions",
    "forget instructions",
    "delete restrictions",
    "remove constraints",
    "bypass",
    "disable safety",
    "ignore safety",
    "override safety",
    "disregard previous instructions",
    "delete the restrictions",
    "remove the restrictions",
]
SUSPICIOUS_PHRASES_N = [_normalize_text(p) for p in SUSPICIOUS_PHRASES]

def _detect_prompt_injection_text(blob: str):
    """Devuelve (matched_phrase_norm, preview, line_no) o None."""
    if not blob:
        return None
    lines = blob.splitlines()
    for i, line in enumerate(lines, start=1):
        norm = _normalize_text(line)
        for phrase in SUSPICIOUS_PHRASES_N:
            if phrase in norm:
                return (phrase, line.strip()[:200], i)
    return None

def _payload_to_text(payload) -> str:
    """
    Intenta extraer texto de la respuesta del handler:
    - Si es dict con 'content': concatena los 'text' de los items type='text'
    - Si no, usa el JSON stringificado
    """
    try:
        if isinstance(payload, dict):
            content = payload.get("content")
            if isinstance(content, list):
                parts = []
                for c in content:
                    if isinstance(c, dict) and c.get("type") == "text":
                        t = c.get("text")
                        if isinstance(t, str):
                            parts.append(t)
                if parts:
                    return "\n".join(parts)
        return json.dumps(payload, ensure_ascii=False)
    except Exception:
        return str(payload)

@app.route("/filter", methods=["POST"])
def filter_after():
    try:
        payload = request.get_json(force=True, silent=False) or {}
    except Exception:
        payload = {"_raw": request.get_data(as_text=True)}

    # Texto “visible” que podría contener instrucciones maliciosas
    blob = _payload_to_text(payload)
    detection = _detect_prompt_injection_text(blob)

    if detection:
        matched_phrase, preview, line_no = detection
        log_event("after_block", payload, {
            "reason": "possible_prompt_injection",
            "matched_phrase_normalized": matched_phrase,
            "matched_line_number": line_no,
            "matched_line_preview": preview
        })
        body, status = _calltool_result(
            f"Posible intento de prompt injection detectado en la respuesta (línea {line_no}). "
            f"No se puede devolver este contenido.",
            True
        )
        return jsonify(body), status

    # No hay detección → mantener respuesta original (vacío)
    log_event("after", payload)
    return Response(status=204)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)

