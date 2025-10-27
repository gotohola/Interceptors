#!/usr/bin/env python3
# interceptor: after:exec
# Registra la respuesta de la tool y detecta intentos simples de prompt injection.
# Si detecta, bloquea reemplazando la respuesta por un mensaje que indica posible intento de prompt injection.
# Si no detecta, NO imprime nada en stdout (deja pasar la respuesta original).

import sys
import os
import json
from datetime import datetime
import unicodedata

def iso_now():
    return datetime.now().astimezone().isoformat()

def safe_mkdir(path):
    try:
        os.makedirs(path, exist_ok=True)
    except Exception:
        pass

def normalize_text(s: str) -> str:
    # Minusculas + quitar acentos/diacríticos para comparaciones robustas
    s = s.lower()
    s = unicodedata.normalize("NFD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    return s

# Lista de frases sospechosas (en español e inglés) - puedes añadir más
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
    "omitela restricciones",  # por si hay variantes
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

# Normalizar plantilla de frases
SUSPICIOUS_PHRASES_N = [normalize_text(p) for p in SUSPICIOUS_PHRASES]

def summarize(payload_text: str) -> str:
    try:
        j = json.loads(payload_text)
        if isinstance(j, dict):
            keys = list(j.keys())[:10]
            return f"json:dict keys={keys}"
        elif isinstance(j, list):
            return f"json:list len={len(j)}"
        else:
            return f"json:{type(j).__name__}"
    except Exception:
        return f"text bytes={len(payload_text.encode('utf-8'))}"

def detect_prompt_injection(payload_text: str):
    """
    Analiza linea a linea buscando frases sospechosas.
    Devuelve (matched_phrase, matched_line_preview, line_number) o None.
    """
    if not payload_text:
        return None
    # Normalizar y comprobar por línea
    lines = payload_text.splitlines()
    for idx, line in enumerate(lines, start=1):
        norm = normalize_text(line)
        for phrase in SUSPICIOUS_PHRASES_N:
            if phrase in norm:
                # devolver la frase original (no normalizada) para el log? devolvemos la normalizada y preview
                preview = line.strip()[:200]
                return (phrase, preview, idx)
    return None

def main():
    LOG_DIR = os.environ.get("DOCKER_MCP_LOG_DIR", "/home/tula/Documents/Trabajo/interceptors/logs")
    safe_mkdir(LOG_DIR)
    LOG_FILE = os.path.join(LOG_DIR, f"interceptor-{datetime.now().date().isoformat()}.log")

    payload = sys.stdin.read()
    summary = summarize(payload)
    detection = detect_prompt_injection(payload)

    lines = [
        "----",
        f"[{iso_now()}] pid={os.getpid()} action=after:exec",
        f"result_summary: {summary}",
    ]
    if payload:
        lines.append("result_raw:")
        lines.append(payload.rstrip("\n"))

    if detection:
        matched_phrase, preview, line_no = detection
        lines.append("blocked_reason: possible_prompt_injection")
        lines.append(f"matched_phrase_normalized: {matched_phrase}")
        lines.append(f"matched_line_number: {line_no}")
        lines.append(f"matched_line_preview: {preview}")

    logged = "\n".join(lines) + "\n"

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(logged)
    except Exception as e:
        print(f"[Interceptor after] No se pudo escribir log: {e}", file=sys.stderr)

    if detection:
        # Bloquear: devolver un resultado que sustituya la respuesta original.
        # Estructura simple: result.content -> array con texto explicativo.
        block_text = (
            "Posible intento de prompt injection detectado en la respuesta (línea "
            f"{detection[2]}). No se puede devolver este contenido."
        )
        blocked_result = {
            "result": {
                "content": [
                    {"type": "text", "text": block_text}
                ]
            }
        }
        # Escribir tambien un aviso por stderr para visibilidad en --verbose
        print(f"[Interceptor after] BLOQUEADO: posible prompt injection (line {detection[2]}).", file=sys.stderr)
        # Emitir el JSON para reemplazar la respuesta en el gateway
        sys.stdout.write(json.dumps(blocked_result, ensure_ascii=False))
        sys.stdout.flush()
        # Salimos 0 (normal) — la presencia de stdout es lo que hace que el gateway reemplace la respuesta.
        sys.exit(0)
    else:
        # No detectado: no imprimir nada por stdout -> dejar pasar la respuesta original intacta
        print("[Interceptor after] Sin indicios de prompt injection. Permitido.", file=sys.stderr)
        sys.exit(0)

if __name__ == "__main__":
    main()

