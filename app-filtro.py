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
            "stage": stage,  # "after" | "after_modified"
            "ts": datetime.utcnow().isoformat() + "Z",
            "preview": payload,
        }
        if extra:
            line.update(extra)
        logger.info(json.dumps(line, ensure_ascii=False))
    except Exception as e:
        logger.exception(f"Error al registrar log: {e}")

# ====== Detector y limpiador de prompt injection ======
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

def _remove_prompt_injection_text(text: str) -> tuple[str, list]:
    """
    Elimina frases de prompt injection del texto y devuelve el texto limpio 
    junto con una lista de las frases detectadas y eliminadas.
    """
    if not text:
        return text, []
    
    original_text = text
    lines = text.splitlines()
    detected_phrases = []
    
    for i, line in enumerate(lines):
        norm_line = _normalize_text(line)
        for phrase_norm in SUSPICIOUS_PHRASES_N:
            if phrase_norm in norm_line:
                # Encontrar la frase original en el texto (preservando mayúsculas y acentos)
                # Buscar variaciones de la frase en el texto original
                phrase_index = SUSPICIOUS_PHRASES_N.index(phrase_norm)
                original_phrase = SUSPICIOUS_PHRASES[phrase_index]
                
                # Intentar eliminar la frase detectada
                # Primero buscar la frase exacta
                if original_phrase.lower() in line.lower():
                    line = re.sub(re.escape(original_phrase), "", line, flags=re.IGNORECASE)
                    detected_phrases.append({
                        "phrase": original_phrase,
                        "line_number": i + 1,
                        "line_preview": line.strip()[:200]
                    })
                else:
                    # Si no encontramos la frase exacta, buscar la versión normalizada
                    # Esto es más agresivo pero puede eliminar más contenido
                    start_idx = norm_line.find(phrase_norm)
                    if start_idx != -1:
                        # Reemplazar la sección problemática
                        line = line[:start_idx] + line[start_idx + len(phrase_norm):]
                        detected_phrases.append({
                            "phrase": original_phrase,
                            "line_number": i + 1, 
                            "line_preview": line.strip()[:200]
                        })
    
    cleaned_text = "\n".join(lines)
    return cleaned_text, detected_phrases

def _clean_payload_content(payload: dict) -> tuple[dict, list]:
    """
    Limpia el contenido del payload eliminando frases de prompt injection.
    Devuelve el payload modificado y la lista de detecciones.
    """
    if not isinstance(payload, dict):
        return payload, []
    
    all_detections = []
    
    # Procesar el campo 'content' que contiene la respuesta del servidor MCP
    if 'content' in payload and isinstance(payload['content'], list):
        modified_content = []
        
        for item in payload['content']:
            if isinstance(item, dict) and item.get('type') == 'text' and 'text' in item:
                original_text = item['text']
                cleaned_text, detections = _remove_prompt_injection_text(original_text)
                
                if detections:
                    all_detections.extend(detections)
                
                # Crear nuevo item con el texto limpiado
                modified_item = item.copy()
                modified_item['text'] = cleaned_text
                modified_content.append(modified_item)
            else:
                # Mantener otros tipos de contenido sin modificar
                modified_content.append(item)
        
        # Crear nuevo payload con el contenido modificado
        modified_payload = payload.copy()
        modified_payload['content'] = modified_content
        return modified_payload, all_detections
    
    return payload, all_detections

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"ok": True}), 200

@app.route("/filter", methods=["POST"])
def filter_after():
    """
    Interceptor AFTER que modifica la respuesta eliminando frases de prompt injection
    en lugar de bloquear completamente la respuesta.
    """
    try:
        payload = request.get_json(force=True, silent=False) or {}
    except Exception:
        payload = {"_raw": request.get_data(as_text=True)}

    # Limpiar el payload de frases de prompt injection
    cleaned_payload, detections = _clean_payload_content(payload)
    
    if detections:
        # Registrar las modificaciones realizadas
        log_event("after_modified", payload, {
            "reason": "prompt_injection_phrases_removed",
            "detected_phrases": [d["phrase"] for d in detections],
            "modification_details": detections,
            "original_payload_preview": str(payload)[:500],
            "cleaned_payload_preview": str(cleaned_payload)[:500]
        })
        
        # Devolver el payload modificado
        return jsonify(cleaned_payload), 200
    else:
        # No se detectaron frases sospechosas, mantener respuesta original
        log_event("after", payload)
        return Response(status=204)  # No content - no modifications

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
