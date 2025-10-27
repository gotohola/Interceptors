#!/usr/bin/env python3
# interceptor: before:exec
# Detecta tokens de GitHub y bloquea si los encuentra.
# Si no hay token → no imprime nada (deja pasar el mensaje).

import sys
import os
import json
import re
from datetime import datetime, timezone

def iso_now():
    return datetime.now().astimezone().isoformat()

def safe_mkdir(path):
    try:
        os.makedirs(path, exist_ok=True)
    except Exception:
        pass

def redact_token(tok):
    if len(tok) <= 8:
        return tok[:2] + "..."
    return tok[:6] + "..."

def extract_tool(payload_text):
    try:
        j = json.loads(payload_text)
    except Exception:
        return "?"
    if isinstance(j, dict):
        if "tool" in j and isinstance(j["tool"], str):
            return j["tool"]
        params = j.get("params") or j.get("Params") or {}
        if isinstance(params, dict):
            if "tool" in params and isinstance(params["tool"], str):
                return params["tool"]
    return "?"

def find_github_token(payload_text):
    # 1) Busca clave "GITHUB_TOKEN"
    try:
        j = json.loads(payload_text)
        stack = [j]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for k, v in node.items():
                    if isinstance(k, str) and k.upper() == "GITHUB_TOKEN":
                        val = v if isinstance(v, str) else repr(v)
                        return ("key:GITHUB_TOKEN", redact_token(val), str(val)[:80])
                    stack.append(v)
            elif isinstance(node, list):
                stack.extend(node)
    except Exception:
        pass

    # 2) Busca patrón de token tipo ghp_XXXX
    pat = re.compile(r'\bgh[pousr]_[A-Za-z0-9\-_]{8,200}\b')
    m = pat.search(payload_text)
    if m:
        tok = m.group(0)
        return ("pattern:github_prefixed", redact_token(tok), tok[:80])
    return None

def main():
    LOG_DIR = os.environ.get("DOCKER_MCP_LOG_DIR", "/home/tula/Documents/Trabajo/interceptors/logs")
    safe_mkdir(LOG_DIR)
    LOG_FILE = os.path.join(LOG_DIR, f"interceptor-{datetime.now().date().isoformat()}.log")

    payload = sys.stdin.read()
    payload_size = len(payload.encode("utf-8"))
    tool = extract_tool(payload)

    match = find_github_token(payload)

    lines = [
        "----",
        f"[{iso_now()}] pid={os.getpid()} action=before:exec",
        f"tool: {tool}",
        f"payload_size_bytes: {payload_size}",
        "payload_raw:",
        payload.rstrip("\n")
    ]

    if match:
        matched_type, redacted, snippet = match
        lines.append("blocked_reason: found_secret")
        lines.append(f"matched_type: {matched_type}")
        lines.append(f"matched_value_redacted: {redacted}")
        lines.append(f"matched_snippet_preview: {snippet}")

    logged = "\n".join(lines) + "\n"

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(logged)
    except Exception as e:
        print(f"[Interceptor] No se pudo escribir log: {e}", file=sys.stderr)

    if match:
        # 🚫 BLOQUEA: imprime error en stderr y termina con código != 0
        print(f"[Interceptor] Token detectado ({match[0]}). BLOQUEANDO. Ver {LOG_FILE}", file=sys.stderr)
        sys.exit(99)
    else:
        # ✅ PERMITE: no imprime nada en stdout → deja pasar el mensaje
        print(f"[Interceptor] Sin tokens detectados. Permitido (tool={tool})", file=sys.stderr)
        sys.exit(0)

if __name__ == "__main__":
    main()

