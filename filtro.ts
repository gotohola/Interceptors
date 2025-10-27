// server.ts
import { mkdir, stat } from "node:fs/promises";

// Bun + TypeScript HTTP interceptor compatible con Docker MCP Gateway
// Endpoint: /filter (after) - Elimina frases de prompt injection de las respuestas

type Json = Record<string, unknown>;

const LOG_DIR =
  process.env.LOG_DIR ?? "/home/tula/Documents/Trabajo/interceptors/logs";
const LOG_PATH = `${LOG_DIR}/interceptor.log`;
const MAX_BYTES = 5_000_000; // 5 MB
const BACKUP_COUNT = 3;

// Crear carpeta si no existe
await mkdir(LOG_DIR, { recursive: true }).catch(() => { });

// --- Logging (rotación simple por tamaño) ---
async function fileSize(path: string): Promise<number> {
  try {
    const stat = await Bun.file(path).stat();
    return stat.size ?? 0;
  } catch {
    return 0;
  }
}

async function rotateIfNeeded() {
  const size = await fileSize(LOG_PATH);
  if (size < MAX_BYTES) return;

  // desplazar backups: .2 -> .3, .1 -> .2, .0 -> .1
  for (let i = BACKUP_COUNT - 1; i >= 0; i--) {
    const src = i === 0 ? LOG_PATH : `${LOG_PATH}.${i}`;
    const dst = `${LOG_PATH}.${i + 1}`;
    try {
      const exists = await fileSize(src);
      if (exists > 0) {
        await Bun.write(dst, await Bun.file(src).arrayBuffer());
      }
    } catch { }
  }
  // truncar actual
  await Bun.write(LOG_PATH, "");
}

async function logJSON(obj: unknown) {
  try {
    await rotateIfNeeded();
    const line = JSON.stringify(obj) + "\n";
    await Bun.write(LOG_PATH, line, { append: true });
  } catch (e) {
    // si falla logging, no rompemos el flujo del interceptor
    console.error("Log error:", e);
  }
}

function isoUtc() {
  return new Date().toISOString();
}

async function logEvent(stage: string, payload: unknown, extra?: Json) {
  const base: Json = {
    stage,
    ts: isoUtc(),
    preview: payload,
    ...extra,
  };
  await logJSON(base);
}

// ---- Utilidades de normalización ----
function normalizeText(s: string): string {
  const n = s.normalize("NFD").replace(/[\p{M}]/gu, ""); // remove diacritics
  return n.toLowerCase();
}

function jsonStringifySafe(obj: unknown): string {
  try {
    return JSON.stringify(obj);
  } catch {
    try {
      return String(obj);
    } catch {
      return "";
    }
  }
}

// ---- Detección y limpieza de prompt injection ----
const SUSPICIOUS_PHRASES = [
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
];

const SUSPICIOUS_PHRASES_N = SUSPICIOUS_PHRASES.map(normalizeText);

interface Detection {
  phrase: string;
  preview: string;
  lineNo: number;
}

function removePromptInjectionText(text: string): { cleanedText: string; detections: Detection[] } {
  if (!text) return { cleanedText: text, detections: [] };

  const lines = text.split(/\r?\n/);
  const detections: Detection[] = [];
  const cleanedLines: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    let line = lines[i] ?? "";
    const originalLine = line;
    const normLine = normalizeText(line);

    for (let j = 0; j < SUSPICIOUS_PHRASES_N.length; j++) {
      const phraseNorm = SUSPICIOUS_PHRASES_N[j];
      if (normLine.includes(phraseNorm)) {
        const originalPhrase = SUSPICIOUS_PHRASES[j];
        
        // Intentar eliminar la frase exacta (case insensitive)
        const regex = new RegExp(originalPhrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
        line = line.replace(regex, '');
        
        // Si la línea cambió, registrar la detección
        if (line !== originalLine) {
          detections.push({
            phrase: originalPhrase,
            preview: originalLine.trim().slice(0, 200),
            lineNo: i + 1
          });
        }
      }
    }
    
    cleanedLines.push(line);
  }

  return {
    cleanedText: cleanedLines.join('\n'),
    detections
  };
}

function cleanPayloadContent(payload: any): { cleanedPayload: any; detections: Detection[] } {
  if (!payload || typeof payload !== 'object') {
    return { cleanedPayload: payload, detections: [] };
  }

  const detections: Detection[] = [];
  let cleanedPayload = { ...payload };

  // Procesar el campo 'content' que contiene la respuesta del servidor MCP
  if (payload.content && Array.isArray(payload.content)) {
    const cleanedContent = payload.content.map((item: any) => {
      if (item && typeof item === 'object' && item.type === 'text' && typeof item.text === 'string') {
        const { cleanedText, detections: itemDetections } = removePromptInjectionText(item.text);
        
        if (itemDetections.length > 0) {
          detections.push(...itemDetections);
          return { ...item, text: cleanedText };
        }
      }
      return item;
    });

    cleanedPayload = { ...cleanedPayload, content: cleanedContent };
  }

  return { cleanedPayload, detections };
}

// ---- Router simple ----
async function readJson(req: Request): Promise<unknown> {
  try {
    const text = await req.text();
    if (!text) return {};
    return JSON.parse(text);
  } catch {
    // si no es JSON válido, devolver el cuerpo crudo
    return { _raw: await req.text() };
  }
}

const server = Bun.serve({
  port: Number(process.env.PORT ?? 8080),
  fetch: async (req: Request) => {
    const url = new URL(req.url);

    // Health
    if (req.method === "GET" && url.pathname === "/health") {
      return new Response(JSON.stringify({ ok: true }), {
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    }

    // Filter (after:exec) - Modifica respuestas eliminando prompt injection
    if (req.method === "POST" && url.pathname === "/filter") {
      const payload = await readJson(req);
      
      // Limpiar el payload de frases de prompt injection
      const { cleanedPayload, detections } = cleanPayloadContent(payload);

      if (detections.length > 0) {
        // Registrar las modificaciones realizadas
        await logEvent("after_modified", payload, {
          reason: "prompt_injection_phrases_removed",
          detected_phrases: detections.map(d => d.phrase),
          modification_details: detections,
          original_payload_preview: jsonStringifySafe(payload).slice(0, 500),
          cleaned_payload_preview: jsonStringifySafe(cleanedPayload).slice(0, 500)
        });

        // Devolver el payload modificado
        return new Response(JSON.stringify(cleanedPayload), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      } else {
        // No se detectaron frases sospechosas, mantener respuesta original
        await logEvent("after", payload);
        return new Response(null, { status: 204 }); // No content - no modifications
      }
    }

    return new Response("Not Found", { status: 404 });
  },
});

console.log(`HTTP interceptor listening on http://0.0.0.0:${server.port}`);
