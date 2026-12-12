const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", ...headers } });

const encoder = new TextEncoder();
const toHex = bytes => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");
const randomToken = () => {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
};
async function hash(value, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(value), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2",salt:encoder.encode(salt),iterations:310000,hash:"SHA-256"},key,256);
  return toHex(bits);
}
async function passwordRecord(password) {
  const salt = randomToken();
  return {salt, hash:await hash(password,salt)};
}
async function verifyPassword(password, salt, expected) {
  const actual = await hash(password,salt);
  return actual === expected;
}
async function digest(value) {
  return toHex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}
function cookie(value, maxAge) {
  return `aura_session=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}
function getCookie(request) {
  const raw = request.headers.get("Cookie") || "";
  const part = raw.split(";").map(x=>x.trim()).find(x=>x.startsWith("aura_session="));
  return part ? part.slice("aura_session=".length) : null;
}
async function admin(env) { return env.DB.prepare("SELECT * FROM admins LIMIT 1").first(); }
async function sessionAdmin(request, env) {
  const token = getCookie(request);
  if (!token) return null;
  const tokenHash = await digest(token);
  const row = await env.DB.prepare("SELECT admin_id, expires_at FROM sessions WHERE token_hash=?").bind(tokenHash).first();
  if (!row || row.expires_at < Date.now()) return null;
  return env.DB.prepare("SELECT id, username FROM admins WHERE id=?").bind(row.admin_id).first();
}
async function body(request) { try { return await request.json(); } catch { return {}; } }

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    if (path === "/api/status" && method === "GET") return json({adminExists:!!(await admin(env))});
    if (path === "/api/apps" && method === "GET") {
      const {results} = await env.DB.prepare("SELECT id,name,image_url AS imageUrl,description,url FROM apps ORDER BY created_at DESC").all();
      return json(results);
    }
    if (path === "/api/setup" && method === "POST") {
      if (await admin(env)) return json({error:"Administrator account already exists."},409);
      const data=await body(request);
      if (!/^[A-Za-z0-9_.-]{3,32}$/.test(data.username||"") || (data.password||"").length<12)
        return json({error:"Use a 3-32 character username and a password of at least 12 characters."},400);
      const record=await passwordRecord(data.password);
      const id=crypto.randomUUID();
      await env.DB.prepare("INSERT INTO admins (id,username,password_salt,password_hash) VALUES (?,?,?,?)").bind(id,data.username,record.salt,record.hash).run();
      return createSession(id,env);
    }
    if (path === "/api/login" && method === "POST") {
      const data=await body(request), a=await admin(env);
      if (!a || a.username!==data.username || !(await verifyPassword(data.password||"",a.password_salt,a.password_hash)))
        return json({error:"Invalid username or password."},401);
      return createSession(a.id,env);
    }
    if (path === "/api/me" && method === "GET") return json({authenticated:!!(await sessionAdmin(request,env))});
    if (path === "/api/logout" && method === "POST") {
      const token=getCookie(request);
      if(token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await digest(token)).run();
      return json({ok:true},200,{ "Set-Cookie":cookie("",0) });
    }
    const current=await sessionAdmin(request,env);
    if (path.startsWith("/api/") && ["/api/apps","/api/account"].includes(path) || path.startsWith("/api/apps/")) {
      if (!current) return json({error:"Please log in to continue."},401);
    }
    if (path === "/api/apps" && method === "POST") {
      const d=await body(request);
      if(!d.name || !validUrl(d.url)) return json({error:"A valid app name and URL are required."},400);
      const id=crypto.randomUUID();
      await env.DB.prepare("INSERT INTO apps (id,name,image_url,description,url) VALUES (?,?,?,?,?)").bind(id,d.name,d.imageUrl||"",d.description||"",d.url).run();
      return json({id});
    }
    const appMatch=path.match(/^\\/api\\/apps\\/([0-9a-f-]+)$/i);
    if(appMatch && method==="PUT") {
      const d=await body(request);
      if(!d.name || !validUrl(d.url)) return json({error:"A valid app name and URL are required."},400);
      await env.DB.prepare("UPDATE apps SET name=?,image_url=?,description=?,url=? WHERE id=?").bind(d.name,d.imageUrl||"",d.description||"",d.url,appMatch[1]).run();
      return json({ok:true});
    }
    if(appMatch && method==="DELETE") {
      await env.DB.prepare("DELETE FROM apps WHERE id=?").bind(appMatch[1]).run(); return json({ok:true});
    }
    if(path==="/api/account" && method==="PUT") {
      const d=await body(request), a=await admin(env);
      if(!a || !(await verifyPassword(d.currentPassword||"",a.password_salt,a.password_hash))) return json({error:"Current password is incorrect."},401);
      if(!/^[A-Za-z0-9_.-]{3,32}$/.test(d.username||"")) return json({error:"Username must be 3-32 characters and use letters, numbers, dots, underscores or hyphens."},400);
      let record={salt:a.password_salt,hash:a.password_hash};
      if(d.newPassword){if(d.newPassword.length<12)return json({error:"New password must be at least 12 characters."},400);record=await passwordRecord(d.newPassword);}
      await env.DB.prepare("UPDATE admins SET username=?,password_salt=?,password_hash=? WHERE id=?").bind(d.username,record.salt,record.hash,a.id).run();
      await env.DB.prepare("DELETE FROM sessions WHERE admin_id=?").bind(a.id).run();
      return json({ok:true},200,{"Set-Cookie":cookie("",0)});
    }
    if (path.startsWith("/api/")) return json({error:"Not found."},404);
    return env.ASSETS.fetch(request);
  }
};
async function createSession(adminId,env){
  const token=randomToken(), tokenHash=await digest(token), expires=Date.now()+7*24*60*60*1000;
  await env.DB.prepare("INSERT INTO sessions (token_hash,admin_id,expires_at) VALUES (?,?,?)").bind(tokenHash,adminId,expires).run();
  return json({ok:true},200,{"Set-Cookie":cookie(token,7*24*60*60)});
}
function validUrl(value){try{const u=new URL(value);return u.protocol==="https:"||u.protocol==="http:";}catch{return false;}}
