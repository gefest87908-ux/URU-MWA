import { makeSession, sessionCookie, json } from "../_auth.js";
function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
export async function onRequestPost({ request, env }) {
  if (!env.ACCESS_PASSWORD || !env.SESSION_SECRET || !env.AUTH_KV) return json({ error: "Сервис авторизации не настроен" }, 503);
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = "login:" + ip;
  const attempts = Number(await env.AUTH_KV.get(key) || "0");
  if (attempts >= 10) return json({ error: "Слишком много попыток" }, 429, { "Retry-After": "900" });
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) return json({ error: "Запрос отклонён" }, 403);
  let body;
  try { body = await request.json(); } catch { return json({ error: "Некорректный запрос" }, 400); }
  if (typeof body?.password !== "string" || body.password.length < 12 || body.password.length > 128) return json({ error: "Пароль должен содержать от 12 до 128 символов" }, 400);
  if (!safeEqual(body.password, env.ACCESS_PASSWORD)) {
    await env.AUTH_KV.put(key, String(attempts + 1), { expirationTtl: 900 });
    return json({ error: "Неверный код" }, 401);
  }
  await env.AUTH_KV.delete(key);
  const token = await makeSession(env.SESSION_SECRET);
  return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(token) });
}