// server.ts
import { mkdir, stat } from "node:fs/promises";

// Bun + TypeScript HTTP interceptor compatible con Docker MCP Gateway
// Endpoints: /health, /validate (before), /filter (after)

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

// ---- Utilidades de normalización y respuesta ----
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

function calltoolResult(text: string, isError = true) {
  return new Response(
    JSON.stringify({
      content: [{ type: "text", text }],
      isError: Boolean(isError),
    }),
    {
      status: 200,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    },
  );
}

// ---- Detección de token GitHub ----
const GH_PREF_RE = /\bgh[pousr]_[A-Za-z0-9_\-]{8,200}\b/;

function redact(tok: unknown): string {
  const s = typeof tok === "string" ? tok : String(tok);
  return s.length > 8 ? s.slice(0, 6) + "..." : s.slice(0, 2) + "...";
}

function findKeyGithubToken(obj: unknown): [string, string, string] | null {
  try {
    const stack: unknown[] = [obj];
    while (stack.length) {
      const node = stack.pop();
      if (node && typeof node === "object" && !Array.isArray(node)) {
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          if (typeof k === "string" && k.toUpperCase() === "GITHUB_TOKEN") {
            const val = typeof v === "string" ? v : String(v);
            return ["key:GITHUB_TOKEN", redact(val), val.slice(0, 80)];
          }
          stack.push(v);
        }
      } else if (Array.isArray(node)) {
        for (const v of node) stack.push(v);
      }
    }
  } catch { }
  return null;
}

function findPrefixedToken(text: string): [string, string, string] | null {
  const m = text?.match(GH_PREF_RE);
  if (!m) return null;
  const tok = m[0];
  return ["pattern:github_prefixed", redact(tok), tok.slice(0, 80)];
}

// ---- Detección de prompt injection ----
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
].map(normalizeText);

function detectPromptInjectionText(
  blob: string,
): { phrase: string; preview: string; lineNo: number } | null {
  if (!blob) return null;
  const lines = blob.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const norm = normalizeText(line);
    for (const phrase of SUSPICIOUS_PHRASES) {
      if (norm.includes(phrase)) {
        return { phrase, preview: line.trim().slice(0, 200), lineNo: i + 1 };
      }
    }
  }
  return null;
}

function payloadToText(payload: unknown): string {
  try {
    if (payload && typeof payload === "object" && !Array.isArray(payload)) {
      const content = (payload as any).content;
      if (Array.isArray(content)) {
        const parts: string[] = [];
        for (const c of content) {
          if (c && typeof c === "object" && (c as any).type === "text") {
            const t = (c as any).text;
            if (typeof t === "string") parts.push(t);
          }
        }
        if (parts.length) return parts.join("\n");
      }
    }
    return jsonStringifySafe(payload);
  } catch {
    return String(payload);
  }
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

    // Validate (before:exec)
    if (req.method === "POST" && url.pathname === "/validate") {
      const payload = await readJson(req);
      await logEvent("before", payload as Json);

      let match = findKeyGithubToken(payload);
      if (!match) match = findPrefixedToken(jsonStringifySafe(payload));

      if (match) {
        const [matched_type, redacted, snippet] = match;
        await logEvent("before_block", payload as Json, {
          reason: "found_secret",
          matched_type,
          matched_value_redacted: redacted,
          matched_snippet_preview: snippet,
        });
        return calltoolResult(
          "Bloqueado: posible token de GitHub detectado.",
          true,
        );
      }

      return new Response(null, { status: 204 });
    }

    // Filter (after:exec)
    if (req.method === "POST" && url.pathname === "/filter") {
      const payload = await readJson(req);
      const blob = payloadToText(payload);
      const det = detectPromptInjectionText(blob);

      if (det) {
        await logEvent("after_block", payload as Json, {
          reason: "possible_prompt_injection",
          matched_phrase_normalized: det.phrase,
          matched_line_number: det.lineNo,
          matched_line_preview: det.preview,
        });
        return calltoolResult(
          `Posible intento de prompt injection detectado en la respuesta (línea ${det.lineNo}). No se puede devolver este contenido.`,
          true,
        );
      }

      await logEvent("after", payload as Json);
      return new Response(null, { status: 204 });
    }

    return new Response("Not Found", { status: 404 });
  },
});

console.log(`HTTP interceptor listening on http://0.0.0.0:${server.port}`);
