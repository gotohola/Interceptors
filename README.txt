1. anti-promptinject.py: Interceptor after:exec que registra respuestas de herramientas y detecta intentos de prompt injection. Bloquea la respuesta si encuentra frases sospechosas, reemplazándola con un mensaje de error.

2. app-filtro.py: Aplicación Flask HTTP con endpoint /filter (after:exec) que modifica respuestas eliminando frases de prompt injection en lugar de bloquear completamente. Registra modificaciones realizadas.

3. app.py: Aplicación Flask HTTP que combina validación before:exec para detectar y bloquear tokens de GitHub, y filtro after:exec para detectar y bloquear prompt injection.

4. filtro-github.py: Interceptor before:exec que detecta tokens de GitHub (clave GITHUB_TOKEN o patrones ghp_XXXX) y bloquea la ejecución si los encuentra. Registra logs de detecciones.

5. filtro.ts: Servidor HTTP en TypeScript (Bun) con endpoints /health, /validate (before:exec para tokens GitHub, bloqueando si detecta), y /filter (after:exec para prompt injection, bloqueando si detecta).

6. server.ts: Servidor HTTP en TypeScript (Bun) similar a filtro.ts, pero el endpoint /filter modifica respuestas eliminando frases de prompt injection en lugar de bloquear.
