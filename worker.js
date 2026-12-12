const COOKIE_NAME = "aura_session";
const SESSION_SECONDS = 60 * 60 * 24 * 7;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers
    }
  });
}

async function hashPassword(password, salt) {
  const data = new TextEncoder().encode(`${salt}:${password}`);
  const hash = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";").map(v => v.trim())
    .find(v => v.startsWith(name + "="));

  return item ? item.substring(name.length + 1) : null;
}

async function getAdmin(request, env) {
  const token = getCookie(request, COOKIE_NAME);
  if (!token) return null;

  const session = await env.DB.prepare(
    "SELECT admin_id, expires_at FROM sessions WHERE token = ?"
  ).bind(token).first();

  if (!session || session.expires_at < Date.now()) return null;

  return session.admin_id;
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (method === "OPTIONS") {
    return new Response(null, { status: 204 });
  }

  if (path === "/api/setup" && method === "POST") {
    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM admins"
    ).first();

    if (count.total > 0) {
      return json({ ok: false, error: "Admin already exists." }, 403);
    }

    const body = await request.json();

    if (!body.username || !body.password || body.password.length < 8) {
      return json({ ok: false, error: "Username and password are required. Password must be at least 8 characters." }, 400);
    }

    const salt = crypto.randomUUID();
    const passwordHash = await hashPassword(body.password, salt);

    await env.DB.prepare(
      "INSERT INTO admins (username, password_hash) VALUES (?, ?)"
    ).bind(body.username, `${salt}:${passwordHash}`).run();

    return json({ ok: true, message: "Admin account created." });
  }

  if (path === "/api/login" && method === "POST") {
    const body = await request.json();

    const admin = await env.DB.prepare(
      "SELECT id, username, password_hash FROM admins WHERE username = ?"
    ).bind(body.username || "").first();

    if (!admin) {
      return json({ ok: false, error: "Invalid username or password." }, 401);
    }

    const [salt, savedHash] = admin.password_hash.split(":");
    const passwordHash = await hashPassword(body.password || "", salt);

    if (passwordHash !== savedHash) {
      return json({ ok: false, error: "Invalid username or password." }, 401);
    }

    const token = crypto.randomUUID() + crypto.randomUUID();
    const expiresAt = Date.now() + SESSION_SECONDS * 1000;

    await env.DB.prepare(
      "INSERT INTO sessions (token, admin_id, expires_at) VALUES (?, ?, ?)"
    ).bind(token, admin.id, expiresAt).run();

    return json(
      { ok: true, message: "Login successful." },
      200,
      {
        "Set-Cookie": `${COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_SECONDS}`
      }
    );
  }

  if (path === "/api/apps" && method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id, name, icon, description, url FROM apps ORDER BY id DESC"
    ).all();

    return json({ ok: true, apps: result.results });
  }

  const adminId = await getAdmin(request, env);

  if (path === "/api/me" && method === "GET") {
    if (!adminId) return json({ ok: false }, 401);

    return json({ ok: true });
  }

  if (path === "/api/logout" && method === "POST") {
    const token = getCookie(request, COOKIE_NAME);

    if (token) {
      await env.DB.prepare(
        "DELETE FROM sessions WHERE token = ?"
      ).bind(token).run();
    }

    return json(
      { ok: true },
      200,
      { "Set-Cookie": `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` }
    );
  }

  if (!adminId) {
    return json({ ok: false, error: "Unauthorized." }, 401);
  }

  if (path === "/api/apps" && method === "POST") {
    const body = await request.json();

    if (!body.name || !body.url) {
      return json({ ok: false, error: "Name and URL are required." }, 400);
    }

    const result = await env.DB.prepare(
      "INSERT INTO apps (name, icon, description, url) VALUES (?, ?, ?, ?)"
    ).bind(body.name, body.icon || "", body.description || "", body.url).run();

    return json({ ok: true, id: result.meta.last_row_id });
  }

  const match = path.match(/^\/api\/apps\/(\d+)$/);

  if (match && method === "PUT") {
    const body = await request.json();

    await env.DB.prepare(
      "UPDATE apps SET name = ?, icon = ?, description = ?, url = ? WHERE id = ?"
    ).bind(body.name, body.icon || "", body.description || "", body.url, Number(match[1])).run();

    return json({ ok: true });
  }

  if (match && method === "DELETE") {
    await env.DB.prepare(
      "DELETE FROM apps WHERE id = ?"
    ).bind(Number(match[1])).run();

    return json({ ok: true });
  }

  return json({ ok: false, error: "Not found." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(request, env);
      } catch (error) {
        return json({ ok: false, error: "Server error." }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
