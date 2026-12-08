const SESSION_COOKIE = "__Host-king_session";
const SESSION_SECONDS = 60 * 60 * 24 * 14;
const encoder = new TextEncoder();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extraHeaders
    }
  });
}
function b64(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromB64(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(normalized), c => c.charCodeAt(0));
}
async function sha256(value) {
  return b64(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}
async function derivePassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 310000 },
    key,
    256
  );
  return b64(bits);
}
function safeEqual(a, b) {
  const left = encoder.encode(a);
  const right = encoder.encode(b);
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) diff |= (left[i] || 0) ^ (right[i] || 0);
  return diff === 0;
}
function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const part = cookies.split(";").map(v => v.trim()).find(v => v.startsWith(name + "="));
  if (!part) return "";
  try { return decodeURIComponent(part.slice(name.length + 1)); } catch { return ""; }
}
function sessionCookie(token) {
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_SECONDS}`;
}
function expiredCookie() {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}
function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try {
    const expected = new URL(request.url);
    const actual = new URL(origin);
    return actual.origin === expected.origin;
  } catch { return false; }
}
async function verifyTurnstile(token, request, env) {
  if (!env.TURNSTILE_SECRET || !token) return false;
  const form = new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token });
  const ip = request.headers.get("CF-Connecting-IP");
  if (ip) form.set("remoteip", ip);
  try {
    const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: form
    });
    const result = await response.json();
    return result.success === true;
  } catch { return false; }
}
function database(env) {
  // در Cloudflare، نام متغیر Binding باید دقیقاً DB باشد.
  if (!env.DB) throw new Error("Missing D1 binding: DB");
  return env.DB;
}
async function currentUser(request, env) {
  const token = getCookie(request, SESSION_COOKIE);
  if (!token) return null;
  const tokenHash = await sha256(token);
  return await database(env).prepare(`
    SELECT u.id, u.username
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > datetime('now')
  `).bind(tokenHash).first();
}
async function createSession(userId, env) {
  const token = b64(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256(token);
  await database(env).prepare(`
    INSERT INTO sessions (user_id, token_hash, expires_at)
    VALUES (?, ?, datetime('now', ?))
  `).bind(userId, tokenHash, `+${SESSION_SECONDS} seconds`).run();
  return token;
}
async function checkRateLimit(request, action, env) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = await sha256(ip);
  const db = database(env);
  const row = await db.prepare(`
    SELECT COUNT(*) AS total FROM auth_attempts
    WHERE ip_hash = ? AND action = ?
      AND created_at > datetime('now', '-10 minutes')
  `).bind(ipHash, action).first();
  const max = action === "register" ? 5 : 12;
  if ((row?.total || 0) >= max) return false;
  await db.prepare("INSERT INTO auth_attempts (ip_hash, action) VALUES (?, ?)").bind(ipHash, action).run();
  return true;
}
async function api(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === "GET" && path === "/api/config") {
    return json({ turnstileSiteKey: env.TURNSTILE_SITE_KEY || "" });
  }
  if (request.method === "GET" && path === "/api/me") {
    const user = await currentUser(request, env);
    return json({ user: user ? { id: user.id, username: user.username } : null });
  }
  if (request.method !== "GET" && !sameOrigin(request)) {
    return json({ error: "درخواست از مبدأ نامعتبر رد شد." }, 403);
  }
  if (request.method === "POST" && path === "/api/logout") {
    const token = getCookie(request, SESSION_COOKIE);
    if (token) {
      await database(env).prepare("DELETE FROM sessions WHERE token_hash = ?")
        .bind(await sha256(token)).run();
    }
    return json({ ok: true }, 200, { "set-cookie": expiredCookie() });
  }
  if (request.method === "POST" && (path === "/api/register" || path === "/api/login")) {
    const action = path === "/api/register" ? "register" : "login";
    if (!(await checkRateLimit(request, action, env))) {
      return json({ error: "تعداد تلاش‌ها زیاد است. ۱۰ دقیقه دیگر دوباره امتحان کن." }, 429);
    }
    let body;
    try { body = await request.json(); } catch { return json({ error: "اطلاعات ارسالی معتبر نیست." }, 400); }
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
      return json({ error: "نام کاربری باید ۳ تا ۲۰ حرف انگلیسی، عدد یا _ باشد." }, 400);
    }
    if (password.length < 10 || password.length > 128) {
      return json({ error: "رمز عبور باید حداقل ۱۰ و حداکثر ۱۲۸ کاراکتر باشد." }, 400);
    }
    const db = database(env);
    if (action === "register") {
      const passed = await verifyTurnstile(String(body.turnstileToken || ""), request, env);
      if (!passed) return json({ error: "تأیید ضدبات انجام نشد. دوباره تلاش کن." }, 400);
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const passwordHash = await derivePassword(password, salt);
      try {
        const inserted = await db.prepare(`
          INSERT INTO users (username, password_hash, password_salt)
          VALUES (?, ?, ?)
        `).bind(username, passwordHash, b64(salt)).run();
        const userId = inserted.meta.last_row_id;
        const token = await createSession(userId, env);
        return json({ ok: true, user: { id: userId, username } }, 201, { "set-cookie": sessionCookie(token) });
      } catch (error) {
        if (String(error).includes("UNIQUE")) return json({ error: "این نام کاربری قبلاً ثبت شده است." }, 409);
        throw error;
      }
    }
    const user = await db.prepare(`
      SELECT id, username, password_hash, password_salt
      FROM users WHERE username = ? COLLATE NOCASE
    `).bind(username).first();
    // برای نام کاربری ناموجود نیز یک هش محاسبه می‌شود تا اختلاف زمانی کمتر شود.
    const salt = user ? fromB64(user.password_salt) : new Uint8Array(16);
    const actual = await derivePassword(password, salt);
    if (!user || !safeEqual(user.password_hash, actual)) {
      return json({ error: "نام کاربری یا رمز عبور اشتباه است." }, 401);
    }
    const token = await createSession(user.id, env);
    return json({ ok: true, user: { id: user.id, username: user.username } }, 200, { "set-cookie": sessionCookie(token) });
  }
  return json({ error: "مسیر پیدا نشد." }, 404);
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/api/")) return await api(request, env);
      const response = await env.ASSETS.fetch(request);
      const headers = new Headers(response.headers);
      headers.set("x-content-type-options", "nosniff");
      headers.set("referrer-policy", "strict-origin-when-cross-origin");
      headers.set("permissions-policy", "camera=(), microphone=(), geolocation=()");
      return new Response(response.body, { status: response.status, headers });
    } catch (error) {
      console.error("KINGSHOP request failed:", error);
      if (url.pathname.startsWith("/api/")) return json({ error: "خطای موقت سرور. تنظیمات Worker و D1 را بررسی کن." }, 500);
      return new Response("خطای موقت سرور", { status: 500 });
    }
  }
};
