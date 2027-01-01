// lib/db.js
import pg from "pg";

// lib/schema.js
var schema_default = `
create table if not exists users (
  id uuid primary key default gen_random_uuid(),
  email text unique,
  password_hash text,
  google_id text unique,
  email_verified boolean not null default false,
  full_name text,
  referral_code text,
  role text not null default 'user',
  failed_logins int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now()
);
create table if not exists sessions (
  session_hash text primary key,
  user_id uuid not null references users(id) on delete cascade,
  expires_at timestamptz not null
);
create table if not exists deriv_connections (
  user_id uuid primary key references users(id) on delete cascade,
  deriv_account_id text not null unique,
  account_type text,
  connected boolean not null default true,
  updated_at timestamptz not null default now()
);
create table if not exists deriv_tokens (
  user_id uuid primary key references users(id) on delete cascade,
  access_token_encrypted text not null,
  expires_at timestamptz not null,
  updated_at timestamptz not null default now()
);
create table if not exists ai_access (
  user_id uuid primary key references users(id) on delete cascade,
  unlocked boolean not null default false
);
create table if not exists sites (
  id text primary key,
  user_id uuid not null references users(id) on delete cascade,
  subdomain text not null unique,
  data text not null
);
create table if not exists commissions (
  site_id text not null references sites(id) on delete cascade,
  month text not null,
  total_cents bigint not null check (total_cents >= 0),
  paid boolean not null default false,
  primary key (site_id, month)
);
create table if not exists subdomains (
  name text primary key,
  user_id uuid not null references users(id) on delete cascade,
  code text not null unique,
  price_cents int not null,
  status text not null default 'pending'
);
create table if not exists settings (
  key text primary key,
  value text not null
);
create table if not exists domain_orders (
  domain text primary key,
  user_id uuid not null references users(id) on delete cascade,
  site text not null,
  code text not null unique,
  price_cents int not null,
  cost_cents int not null,
  status text not null default 'pending',
  order_id text,
  note text not null default ''
);
`;

// lib/db.js
var pool;
var ready;
async function query(text2, params) {
  if (!pool) {
    const env3 = process.env;
    const url = env3.DATABASE_URL || env3.POSTGRES_URL || env3[Object.keys(env3).find((k) => k.endsWith("_DATABASE_URL")) || ""];
    if (!url) throw new Error("DATABASE_URL is missing from Vercel.");
    pool = new pg.Pool({ connectionString: url, max: 3 });
  }
  if (!ready) {
    ready = pool.query(schema_default).catch((error) => {
      ready = null;
      throw error;
    });
  }
  await ready;
  return (await pool.query(text2, params)).rows;
}

// lib/crypto.js
import crypto2 from "node:crypto";
import { promisify } from "node:util";
var scrypt = promisify(crypto2.scrypt);
var randomToken = () => crypto2.randomBytes(48).toString("base64url");
var hashToken = (token) => crypto2.createHash("sha256").update(token).digest("hex");
async function hashPassword(password) {
  const salt = crypto2.randomBytes(16);
  const key = await scrypt(password, salt, 64);
  return `${salt.toString("base64")}.${key.toString("base64")}`;
}
async function verifyPassword(password, stored) {
  const [salt, key] = String(stored).split(".");
  if (!salt || !key) return false;
  const expected = Buffer.from(key, "base64");
  const actual = await scrypt(password, Buffer.from(salt, "base64"), expected.length);
  return crypto2.timingSafeEqual(actual, expected);
}
function encryptionKey() {
  const secret = process.env.ENCRYPTION_KEY;
  if (!secret || secret.length < 32) {
    throw new Error("ENCRYPTION_KEY (32+ characters) is missing from Vercel.");
  }
  return crypto2.createHash("sha256").update(secret).digest();
}
function encrypt(text2) {
  const iv = crypto2.randomBytes(12);
  const cipher = crypto2.createCipheriv("aes-256-gcm", encryptionKey(), iv);
  const data = Buffer.concat([cipher.update(text2, "utf8"), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map((b) => b.toString("base64")).join(".");
}

// lib/session.js
var NAME = "botforge_session";
var MAX_AGE = 30 * 24 * 60 * 60;
var cookie = (name, value, maxAge) => `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
function readCookie(req, name) {
  for (const part of (req.headers.cookie || "").split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) {
      try {
        return decodeURIComponent(rest.join("="));
      } catch {
        return null;
      }
    }
  }
  return null;
}
function addCookies(res, ...cookies) {
  const current = res.getHeader("Set-Cookie") || [];
  res.setHeader("Set-Cookie", [].concat(current, cookies));
}
async function createSession(userId, res) {
  const token = randomToken();
  await query(
    "insert into sessions (session_hash, user_id, expires_at) values ($1, $2, now() + interval '30 days')",
    [hashToken(token), userId]
  );
  addCookies(res, cookie(NAME, token, MAX_AGE));
}
async function getUser(req) {
  const token = readCookie(req, NAME);
  if (!token) return null;
  const [user] = await query(
    `select u.* from sessions s join users u on u.id = s.user_id
     where s.session_hash = $1 and s.expires_at > now()`,
    [hashToken(token)]
  );
  return user || null;
}
async function destroySession(req, res) {
  const token = readCookie(req, NAME);
  if (token) await query("delete from sessions where session_hash = $1", [hashToken(token)]);
  addCookies(res, cookie(NAME, "", 0));
}
var currentSessionHash = (req) => hashToken(readCookie(req, NAME) || "");

// lib/http.js
var appUrl = () => (process.env.APP_URL || "https://botdforge.vercel.app").replace(/\/+$/, "");
function handler(method, fn) {
  return async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    if (req.method !== method) {
      res.setHeader("Allow", method);
      return res.status(405).json({ error: "Method not allowed." });
    }
    if (method === "POST" && !String(req.headers["content-type"]).startsWith("application/json")) {
      return res.status(415).json({ error: "JSON required." });
    }
    try {
      return await fn(req, res);
    } catch (error) {
      console.error(error);
      return res.status(500).json({ error: "Server error. Please try again." });
    }
  };
}
var passwordProblem = (p) => typeof p !== "string" || p.length < 8 || p.length > 200 || !/[0-9]/.test(p) || !/[A-Z]/.test(p) ? "Password needs 8+ characters, a number and an uppercase letter." : null;
var cleanEmail = (e) => String(e || "").trim().toLowerCase();

// api/auth/register.js
var register_default = handler("POST", async (req, res) => {
  const { password, name, referral } = req.body || {};
  const email = cleanEmail(req.body?.email);
  if (!/^\S+@\S+\.\S+$/.test(email) || email.length > 254) {
    return res.status(400).json({ error: "Enter a valid email." });
  }
  const problem = passwordProblem(password);
  if (problem) return res.status(400).json({ error: problem });
  const [user] = await query(
    `insert into users (email, password_hash, full_name, referral_code)
     values ($1, $2, $3, $4) on conflict (email) do nothing returning id`,
    [
      email,
      await hashPassword(password),
      String(name || "").slice(0, 100) || null,
      String(referral || "").slice(0, 50) || null
    ]
  );
  if (!user) return res.status(409).json({ error: "That email already has an account. Log in instead." });
  await createSession(user.id, res);
  return res.status(200).json({ authenticated: true });
});

// api/auth/login.js
var login_default = handler("POST", async (req, res) => {
  const password = String(req.body?.password || "").slice(0, 200);
  const [user] = await query(
    "select id, password_hash, locked_until > now() as locked from users where email = $1",
    [cleanEmail(req.body?.email)]
  );
  if (user?.locked) {
    return res.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  }
  if (!user?.password_hash || !await verifyPassword(password, user.password_hash)) {
    if (user) {
      await query(
        `update users set
           locked_until = case when failed_logins >= 4 then now() + interval '15 minutes' end,
           failed_logins = case when failed_logins >= 4 then 0 else failed_logins + 1 end
         where id = $1`,
        [user.id]
      );
    }
    return res.status(401).json({ error: "Incorrect email or password." });
  }
  await query("update users set failed_logins = 0, locked_until = null where id = $1", [user.id]);
  await createSession(user.id, res);
  return res.status(200).json({ authenticated: true });
});

// api/auth/logout.js
var logout_default = handler("POST", async (req, res) => {
  await destroySession(req, res);
  return res.status(200).json({ authenticated: false });
});

// api/auth/session.js
var session_default = handler("GET", async (req, res) => {
  const user = await getUser(req);
  if (!user) return res.status(200).json({ authenticated: false });
  const [deriv] = await query("select * from deriv_connections where user_id = $1", [user.id]);
  const [ai] = await query("select unlocked from ai_access where user_id = $1", [user.id]);
  return res.status(200).json({
    authenticated: true,
    user: {
      id: user.id,
      email: user.email,
      full_name: user.full_name,
      role: user.role,
      has_password: Boolean(user.password_hash)
    },
    deriv: {
      connected: deriv?.connected || false,
      account_id: deriv?.deriv_account_id || null,
      account_type: deriv?.account_type || null
    },
    ai_unlocked: ai?.unlocked || false
  });
});

// api/auth/password.js
var password_default = handler("POST", async (req, res) => {
  const user = await getUser(req);
  if (!user?.email) return res.status(401).json({ error: "Please sign in with email or Google first." });
  const { password, current } = req.body || {};
  if (user.password_hash && !await verifyPassword(String(current || "").slice(0, 200), user.password_hash)) {
    return res.status(403).json({ error: "Current password is incorrect." });
  }
  const problem = passwordProblem(password);
  if (problem) return res.status(400).json({ error: problem });
  await query("update users set password_hash = $1 where id = $2", [await hashPassword(password), user.id]);
  await query("delete from sessions where user_id = $1 and session_hash <> $2", [user.id, currentSessionHash(req)]);
  return res.status(200).json({ saved: true });
});

// api/auth/google/start.js
var start_default = handler("GET", async (req, res) => {
  if (!process.env.GOOGLE_CLIENT_ID) return res.redirect(302, "/?auth_error=google_not_set_up");
  const state = randomToken();
  addCookies(res, cookie("google_state", state, 600));
  const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  url.search = new URLSearchParams({
    client_id: process.env.GOOGLE_CLIENT_ID,
    redirect_uri: `${appUrl()}/api/auth/google/callback`,
    response_type: "code",
    scope: "openid email profile",
    state,
    prompt: "select_account"
  });
  return res.redirect(302, url.toString());
});

// api/auth/google/callback.js
var callback_default = handler("GET", async (req, res) => {
  const { code, state } = req.query;
  const saved = readCookie(req, "google_state");
  addCookies(res, cookie("google_state", "", 0));
  const fail = () => res.redirect(302, "/?auth_error=google_failed");
  if (!code || !state || state !== saved) return fail();
  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    body: new URLSearchParams({
      code,
      client_id: process.env.GOOGLE_CLIENT_ID,
      client_secret: process.env.GOOGLE_CLIENT_SECRET,
      redirect_uri: `${appUrl()}/api/auth/google/callback`,
      grant_type: "authorization_code"
    })
  });
  const tokens = await tokenRes.json();
  if (!tokenRes.ok) return fail();
  const infoRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
    headers: { Authorization: `Bearer ${tokens.access_token}` }
  });
  const info = await infoRes.json();
  if (!infoRes.ok || !info.sub || !info.email_verified) return fail();
  const email = cleanEmail(info.email);
  let [user] = await query("select id from users where google_id = $1", [info.sub]);
  if (!user) {
    await query(
      "delete from sessions where user_id in (select id from users where email = $1 and not email_verified)",
      [email]
    );
    [user] = await query(
      `insert into users (email, google_id, full_name, email_verified) values ($1, $2, $3, true)
       on conflict (email) do update set
         google_id = excluded.google_id,
         password_hash = case when users.email_verified then users.password_hash end,
         email_verified = true
       returning id`,
      [email, info.sub, info.name || null]
    );
  }
  await createSession(user.id, res);
  return res.redirect(302, "/");
});

// api/auth/deriv/token.js
var token_default = handler("POST", async (req, res) => {
  const user = await getUser(req);
  if (!user) return res.status(401).json({ error: "Please log in first." });
  const token = String(req.body?.token || "").trim();
  if (!token || token.length > 500 || /\s/.test(token)) {
    return res.status(400).json({ error: "Enter a valid Deriv API token." });
  }
  const reply = await fetch("https://api.derivws.com/trading/v1/options/accounts", {
    headers: {
      Authorization: `Bearer ${token}`,
      "Deriv-App-ID": process.env.DERIV_PAT_APP_ID || "34ANBPdRnPmbX9aUifyUs"
    }
  });
  const data = await reply.json().catch(() => ({}));
  if (!reply.ok) {
    const reason = String(data.errors?.[0]?.message || data.error?.message || "").slice(0, 200);
    console.error("Deriv token rejected:", reply.status, reason);
    return res.status(400).json({ error: `Deriv rejected the token (${reply.status}). ${reason}` });
  }
  const account = [].concat(data.data || [])[0];
  const accountId = String(account?.account_id || account?.loginid || account?.id || "");
  if (!accountId) return res.status(400).json({ error: "No Deriv options account found for this token." });
  const [owner] = await query("select user_id from deriv_connections where deriv_account_id = $1", [accountId]);
  if (owner && owner.user_id !== user.id) {
    return res.status(409).json({ error: "This Deriv account is already linked to another BotForge user." });
  }
  const [linked] = await query(
    `insert into deriv_connections (user_id, deriv_account_id, account_type) values ($1, $2, $3)
     on conflict (user_id) do update set connected = true, updated_at = now()
     where deriv_connections.deriv_account_id = excluded.deriv_account_id
     returning user_id`,
    [user.id, accountId, String(account.account_type || "unknown")]
  );
  if (!linked) return res.status(409).json({ error: "Your account is already linked to a different Deriv account." });
  await query(
    `insert into deriv_tokens (user_id, access_token_encrypted, expires_at) values ($1, $2, now() + interval '90 days')
     on conflict (user_id) do update set access_token_encrypted = excluded.access_token_encrypted,
     expires_at = excluded.expires_at, updated_at = now()`,
    [user.id, encrypt(token)]
  );
  return res.status(200).json({ linked: true, account_id: accountId });
});

// lib/admin.js
var isAdmin = (user) => Boolean(process.env.ADMIN_EMAIL) && user.email === process.env.ADMIN_EMAIL.trim().toLowerCase();

// lib/mpesa.js
var env = process.env;
var base = () => env.MPESA_ENV === "live" ? "https://api.safaricom.co.ke" : "https://sandbox.safaricom.co.ke";
var stkReady = () => ["MPESA_CONSUMER_KEY", "MPESA_CONSUMER_SECRET", "MPESA_SHORTCODE", "MPESA_PASSKEY"].every((k) => env[k]);
var kesPrice = () => Math.round(Number(env.KES_PRICE)) || 650;
function cleanPhone(value) {
  const m = String(value || "").replace(/[\s-]/g, "").match(/^(?:\+?254|0)?([17]\d{8})$/);
  return m ? "254" + m[1] : null;
}
async function call(path, body) {
  const auth = Buffer.from(env.MPESA_CONSUMER_KEY + ":" + env.MPESA_CONSUMER_SECRET).toString("base64");
  const login = await fetch(base() + "/oauth/v1/generate?grant_type=client_credentials", {
    headers: { Authorization: "Basic " + auth }
  });
  const { access_token } = await login.json();
  if (!access_token) throw new Error("M-Pesa login failed.");
  const timestamp = new Date(Date.now() + 3 * 36e5).toISOString().replace(/\D/g, "").slice(0, 14);
  const password = Buffer.from(env.MPESA_SHORTCODE + env.MPESA_PASSKEY + timestamp).toString("base64");
  const response = await fetch(base() + path, {
    method: "POST",
    headers: { Authorization: "Bearer " + access_token, "Content-Type": "application/json" },
    body: JSON.stringify({ BusinessShortCode: env.MPESA_SHORTCODE, Password: password, Timestamp: timestamp, ...body })
  });
  return response.json();
}
async function stkPush(phone, reference, callbackUrl, amount = kesPrice()) {
  const data = await call("/mpesa/stkpush/v1/processrequest", {
    TransactionType: env.MPESA_TILL ? "CustomerBuyGoodsOnline" : "CustomerPayBillOnline",
    Amount: amount,
    PartyA: phone,
    PartyB: env.MPESA_TILL || env.MPESA_SHORTCODE,
    PhoneNumber: phone,
    CallBackURL: callbackUrl,
    AccountReference: reference.slice(0, 12),
    TransactionDesc: "Domain"
  });
  if (data.ResponseCode !== "0") throw new Error(data.errorMessage || "M-Pesa request failed.");
  return data.CheckoutRequestID;
}
async function stkStatus(id) {
  const data = await call("/mpesa/stkpushquery/v1/query", { CheckoutRequestID: id });
  const code = data.ResultCode === void 0 ? null : String(data.ResultCode);
  if (code === "0") return "active";
  return code === null || code === "4999" ? "waiting" : "failed";
}

// api/domains.js
var PRICE_CENTS = 500;
var SUB = /^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$/;
var RESERVED = ["www", "api", "app", "admin", "mail", "botforge"];
var valid = (name) => SUB.test(name) && !RESERVED.includes(name);
async function settle(name) {
  const [order] = await query("select user_id, code, status from subdomains where name = $1", [name]);
  if (!order) return null;
  if (order.status !== "pending" || !order.code.startsWith("STK:") || order.code.startsWith("STK:NEW")) return order;
  let result = "waiting";
  try {
    result = await stkStatus(order.code.slice(4));
  } catch (error) {
    console.error(error);
  }
  if (result === "active") {
    await query("update subdomains set status = $1 where name = $2 and code = $3", ["active", name, order.code]);
    return { ...order, status: "active" };
  }
  if (result === "failed") {
    await query("delete from subdomains where name = $1 and code = $2 and status = $3", [name, order.code, "pending"]);
    return null;
  }
  return order;
}
async function free(name, user) {
  const [site] = await query("select user_id from sites where subdomain = $1", [name]);
  if (site && site.user_id !== user.id) return false;
  return !await settle(name);
}
async function handler2(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const fail = (code, error) => res.status(code).json({ error });
  try {
    const user = await getUser(req);
    if (!user) return fail(401, "Please log in.");
    const admin = isAdmin(user);
    if (req.method === "GET" && req.query.check !== void 0) {
      const name = String(req.query.check).trim().toLowerCase();
      if (!valid(name)) return fail(400, "Choose 3-30 letters, numbers or hyphens.");
      const available = await free(name, user);
      const others = [];
      for (const end of ["fx", "trader", "pro", "hub"]) {
        const other = name.slice(0, 24) + end;
        if (others.length < 2 && await free(other, user)) others.push(other);
      }
      const [info] = await query("select value from settings where key = $1", ["payment"]);
      return res.status(200).json({
        name,
        available,
        others,
        price: PRICE_CENTS,
        kes: kesPrice(),
        stk: Boolean(stkReady()),
        instructions: info?.value || ""
      });
    }
    if (req.method === "GET" && req.query.status !== void 0) {
      const order = await settle(String(req.query.status));
      return res.status(200).json({ status: order && order.user_id === user.id ? order.status === "active" ? "active" : "waiting" : "failed" });
    }
    if (req.method === "GET") {
      const waiting = await query("select name from subdomains where user_id = $1 and status = $2", [user.id, "pending"]);
      for (const row of waiting) await settle(row.name);
      const [info] = await query("select value from settings where key = $1", ["payment"]);
      return res.status(200).json({
        admin,
        price: PRICE_CENTS,
        instructions: info?.value || "",
        mine: await query("select name, status from subdomains where user_id = $1 order by name", [user.id]),
        pending: admin ? await query(
          `select d.name, d.code, u.email from subdomains d join users u on u.id = d.user_id
               where d.status = $1 order by d.name`,
          ["pending"]
        ) : []
      });
    }
    if (req.method !== "POST" || !String(req.headers["content-type"]).startsWith("application/json")) {
      return fail(405, "Method not allowed.");
    }
    const body = req.body || {};
    if (body.pay) {
      const name = String(body.pay.name || "").trim().toLowerCase();
      const phone = cleanPhone(body.pay.phone);
      if (!stkReady()) return fail(503, "M-Pesa prompts are not set up yet.");
      if (!valid(name)) return fail(400, "Choose 3-30 letters, numbers or hyphens.");
      if (!phone) return fail(400, "Enter a Safaricom number, e.g. 0712 345 678.");
      if (!await free(name, user)) return fail(409, "That subdomain is taken or still being paid for.");
      const temp = "STK:NEW:" + crypto.randomUUID();
      const [held] = await query(
        `insert into subdomains (name, user_id, code, price_cents) values ($1, $2, $3, $4)
         on conflict do nothing returning name`,
        [name, user.id, temp, PRICE_CENTS]
      );
      if (!held) return fail(409, "That subdomain is taken.");
      try {
        const id = await stkPush(phone, name, appUrl() + "/api/pay/callback");
        await query("update subdomains set code = $1 where name = $2", ["STK:" + id, name]);
      } catch (error) {
        console.error(error);
        await query("delete from subdomains where name = $1 and code = $2", [name, temp]);
        return fail(502, "Could not send the M-Pesa prompt. Try again.");
      }
      return res.status(200).json({ sent: true });
    }
    if (body.buy) {
      const name = String(body.buy.name || "").trim().toLowerCase();
      const code = String(body.buy.code || "").trim().toUpperCase();
      if (!SUB.test(name) || RESERVED.includes(name)) {
        return fail(400, "Choose 3-30 letters, numbers or hyphens.");
      }
      if (!/^[A-Z0-9]{8,30}$/.test(code)) return fail(400, "Enter the payment transaction code.");
      const [used] = await query("select user_id from sites where subdomain = $1", [name]);
      if (used && used.user_id !== user.id) return fail(409, "That subdomain is taken.");
      const [order] = await query(
        `insert into subdomains (name, user_id, code, price_cents) values ($1, $2, $3, $4)
         on conflict do nothing returning name`,
        [name, user.id, code, PRICE_CENTS]
      );
      if (!order) return fail(409, "That subdomain or payment code is already used.");
      return res.status(200).json({ ordered: true });
    }
    if (!admin) return fail(403, "Admin only.");
    if (body.approve) {
      await query("update subdomains set status = $1 where name = $2", ["active", String(body.approve)]);
    } else if (body.reject) {
      await query("delete from subdomains where name = $1 and status = $2", [String(body.reject), "pending"]);
    } else if (typeof body.instructions === "string") {
      await query(
        `insert into settings (key, value) values ($1, $2)
         on conflict (key) do update set value = excluded.value`,
        ["payment", body.instructions.slice(0, 300)]
      );
    } else {
      return fail(400, "Nothing to do.");
    }
    return res.status(200).json({ saved: true });
  } catch (error) {
    console.error(error);
    return fail(500, "Server error. Please try again.");
  }
}

// api/auth/delete.js
var delete_default = handler("POST", async (req, res) => {
  const user = await getUser(req);
  if (!user) return res.status(401).json({ error: "Please log in." });
  if (req.body?.confirm !== "DELETE") return res.status(400).json({ error: "Type DELETE to confirm." });
  if (isAdmin(user)) return res.status(403).json({ error: "The owner account cannot be deleted." });
  const [owed] = await query(
    `select 1 as owed from commissions c join sites s on s.id = c.site_id
     where s.user_id = $1 and not c.paid and c.total_cents > 0 limit 1`,
    [user.id]
  );
  if (owed) return res.status(409).json({ error: "You have unpaid earnings. Ask for payment before deleting." });
  await destroySession(req, res);
  await query("delete from users where id = $1", [user.id]);
  return res.status(200).json({ deleted: true });
});

// api/pay/callback.js
function handler3(req, res) {
  return res.status(200).json({ ResultCode: 0, ResultDesc: "Accepted" });
}

// lib/registrar.js
var env2 = process.env;
async function call2(path, body, anonymous) {
  const url = new URL("https://api.vercel.com" + path);
  const headers = { "Content-Type": "application/json" };
  if (!anonymous) {
    if (env2.VERCEL_TEAM_ID) url.searchParams.set("teamId", env2.VERCEL_TEAM_ID);
    if (env2.VERCEL_TOKEN) headers.Authorization = "Bearer " + env2.VERCEL_TOKEN;
  }
  const response = await fetch(url, body ? { method: "POST", headers, body: JSON.stringify(body) } : { headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error?.message || data.message || "Registrar request failed.");
    error.status = response.status;
    error.code = data.error?.code || data.code;
    throw error;
  }
  return data;
}
async function lookup(path) {
  try {
    return await call2(path, void 0, true);
  } catch (error) {
    if (!env2.VERCEL_TOKEN || error.status !== 401 && error.status !== 403) throw error;
    return call2(path);
  }
}
var canBuy = () => Boolean(env2.VERCEL_TOKEN && env2.VERCEL_PROJECT_ID);
var maxUsd = () => Number(env2.DOMAIN_MAX_USD) || 15;
async function quote(domain) {
  try {
    const name = encodeURIComponent(domain);
    const { available } = await lookup(`/v1/registrar/domains/${name}/availability`);
    if (!available) return null;
    const price = await lookup(`/v1/registrar/domains/${name}/price`);
    const cost = Number(price.purchasePrice);
    if (!(cost > 0) || cost > maxUsd() || price.years !== 1) return null;
    const markup = env2.DOMAIN_MARKUP === void 0 ? 2 : Number(env2.DOMAIN_MARKUP) || 0;
    const cents = Math.round((cost + markup) * 100);
    return {
      domain,
      cost,
      cents,
      renewal: Number(price.renewalPrice),
      kes: Math.ceil(cents / 100 * (Number(env2.KES_RATE) || 130))
    };
  } catch (error) {
    if (error.status === 400) return null;
    throw error;
  }
}
var currentCost = async (domain) => Number((await lookup(`/v1/registrar/domains/${encodeURIComponent(domain)}/price`)).purchasePrice);
var buyDomain = (domain, price, contact) => call2(`/v1/registrar/domains/${encodeURIComponent(domain)}/buy`, {
  autoRenew: false,
  years: 1,
  expectedPrice: price,
  contactInformation: contact
});
var getOrder = (id) => call2(`/v1/registrar/orders/${encodeURIComponent(id)}`);
async function attachDomain(domain) {
  const project = encodeURIComponent(env2.VERCEL_PROJECT_ID);
  try {
    await call2(`/v10/projects/${project}/domains`, { name: domain });
  } catch (error) {
    await call2(`/v9/projects/${project}/domains/${encodeURIComponent(domain)}`).catch(() => {
      throw error;
    });
  }
}

// api/realdomains.js
var DOMAIN = /^[a-z0-9][a-z0-9-]{1,40}[a-z0-9]\.[a-z]{2,10}$/;
var SITE = /^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$/;
var ENDINGS = ["com", "site", "xyz", "online"];
var CONTACT = ["firstName", "lastName", "email", "phone", "address1", "city", "state", "zip", "country"];
var get = async (domain) => (await query("select * from domain_orders where domain = $1", [domain]))[0];
var set = (domain, status, note = "") => query("update domain_orders set status = $1, note = $2 where domain = $3", [status, note.slice(0, 200), domain]);
var setting = async (key) => (await query("select value from settings where key = $1", [key]))[0]?.value || "";
async function fulfill(domain) {
  const [order] = await query(
    "update domain_orders set status = 'buying' where domain = $1 and status = 'paid' returning *",
    [domain]
  );
  if (!order) return;
  const saved = await setting("registrant");
  if (!canBuy() || !saved) return set(domain, "paid", "Add VERCEL_TOKEN and the domain owner details, then tap Buy.");
  let price;
  try {
    price = await currentCost(domain);
  } catch (error) {
    return set(domain, "paid", error.message);
  }
  if (Math.round(price * 100) > order.cost_cents) return set(domain, "paid", "The registrar price went up.");
  try {
    const { orderId } = await buyDomain(domain, price, JSON.parse(saved));
    await query(
      "update domain_orders set status = 'ordered', order_id = $1, note = '' where domain = $2",
      [orderId, domain]
    );
  } catch (error) {
    console.error(error);
    return set(domain, error.status >= 400 && error.status < 500 ? "paid" : "check", error.message);
  }
  await confirm(domain);
}
async function confirm(domain) {
  const order = await get(domain);
  if (order?.status !== "ordered") return;
  try {
    const result = await getOrder(order.order_id);
    if (result.status === "failed") return set(domain, "paid", "The registrar order failed.");
    if (result.status !== "completed") return;
    await attachDomain(domain);
    await set(domain, "active");
  } catch (error) {
    console.error(error);
  }
}
async function settle2(domain) {
  let order = await get(domain);
  if (!order) return null;
  if (order.status === "pending" && order.code.startsWith("STK:") && !order.code.startsWith("STK:NEW")) {
    let result = "waiting";
    try {
      result = await stkStatus(order.code.slice(4));
    } catch (error) {
      console.error(error);
    }
    if (result === "failed") {
      await query("delete from domain_orders where domain = $1 and code = $2 and status = 'pending'", [domain, order.code]);
      return null;
    }
    if (result === "active") {
      await query("update domain_orders set status = 'paid' where domain = $1 and status = 'pending'", [domain]);
      await fulfill(domain);
    }
  }
  await confirm(domain);
  return get(domain);
}
async function handler4(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const fail = (code, error) => res.status(code).json({ error });
  try {
    const user = await getUser(req);
    if (!user) return fail(401, "Please log in.");
    const admin = isAdmin(user);
    if (req.method === "GET" && req.query.check !== void 0) {
      const domain = String(req.query.check).trim().toLowerCase();
      if (!DOMAIN.test(domain)) return fail(400, "Enter a domain like yourbrand.com");
      const label = domain.slice(0, domain.indexOf("."));
      const offer = async (d) => await settle2(d) ? null : quote(d);
      const main = await offer(domain);
      const others = (await Promise.all(
        ENDINGS.map((e) => `${label}.${e}`).filter((d) => d !== domain).map((d) => offer(d).catch(() => null))
      )).filter(Boolean);
      return res.status(200).json({
        domain,
        available: Boolean(main),
        ...main,
        others,
        stk: Boolean(stkReady()),
        instructions: await setting("payment")
      });
    }
    if (req.method === "GET" && req.query.status !== void 0) {
      const order2 = await settle2(String(req.query.status));
      const mine = order2 && order2.user_id === user.id;
      return res.status(200).json({ status: mine ? order2.status === "pending" ? "waiting" : order2.status : "failed" });
    }
    if (req.method === "GET") {
      const open = await query(
        "select domain from domain_orders where user_id = $1 and status in ('pending','ordered')",
        [user.id]
      );
      for (const row of open) await settle2(row.domain);
      return res.status(200).json({
        admin,
        ready: canBuy(),
        mine: await query("select domain, site, status from domain_orders where user_id = $1 order by domain", [user.id]),
        orders: admin ? await query(
          `select d.domain, d.status, d.note, d.code, u.email from domain_orders d join users u on u.id = d.user_id
           where d.status <> 'active' order by d.domain`
        ) : [],
        registrant: admin ? JSON.parse(await setting("registrant") || "{}") : {}
      });
    }
    if (req.method !== "POST" || !String(req.headers["content-type"]).startsWith("application/json")) {
      return fail(405, "Method not allowed.");
    }
    const body = req.body || {};
    const order = body.order;
    if (order) {
      const domain = String(order.domain || "").trim().toLowerCase();
      const site = String(order.site || "").trim().toLowerCase();
      if (!DOMAIN.test(domain)) return fail(400, "Enter a domain like yourbrand.com");
      if (!SITE.test(site)) return fail(400, "Site name: 3-30 letters, numbers or hyphens.");
      let phone, code;
      if (order.phone !== void 0) {
        if (!stkReady()) return fail(503, "M-Pesa prompts are not set up yet.");
        phone = cleanPhone(order.phone);
        if (!phone) return fail(400, "Enter a Safaricom number, e.g. 0712 345 678.");
        code = "STK:NEW:" + crypto.randomUUID();
      } else {
        code = String(order.code || "").trim().toUpperCase();
        if (!/^[A-Z0-9]{8,30}$/.test(code)) return fail(400, "Enter the payment transaction code.");
      }
      if (await settle2(domain)) return fail(409, "That domain is already ordered.");
      const price = await quote(domain);
      if (!price) return fail(409, "That domain is not available.");
      const [held] = await query(
        `insert into domain_orders (domain, user_id, site, code, price_cents, cost_cents)
         values ($1, $2, $3, $4, $5, $6) on conflict do nothing returning domain`,
        [domain, user.id, site, code, price.cents, Math.round(price.cost * 100)]
      );
      if (!held) return fail(409, "That domain or payment code is already used.");
      if (phone) {
        try {
          const id = await stkPush(phone, domain, appUrl() + "/api/pay/callback", price.kes);
          await query("update domain_orders set code = $1 where domain = $2", ["STK:" + id, domain]);
        } catch (error) {
          console.error(error);
          await query("delete from domain_orders where domain = $1 and code = $2", [domain, code]);
          return fail(502, "Could not send the M-Pesa prompt. Try again.");
        }
      }
      return res.status(200).json({ ordered: true });
    }
    if (!admin) return fail(403, "Admin only.");
    if (body.approve) {
      const domain = String(body.approve);
      await query("update domain_orders set status = 'paid' where domain = $1 and status = 'pending'", [domain]);
      await fulfill(domain);
    } else if (body.retry) {
      const domain = String(body.retry);
      await query("update domain_orders set status = 'paid' where domain = $1 and status in ('check','buying')", [domain]);
      await fulfill(domain);
    } else if (body.reject) {
      await query("delete from domain_orders where domain = $1 and status in ('pending','paid')", [String(body.reject)]);
    } else if (body.registrant) {
      const contact = {};
      for (const key of CONTACT) contact[key] = String(body.registrant[key] || "").trim().slice(0, 100);
      contact.country = contact.country.toUpperCase();
      if (CONTACT.some((key) => !contact[key])) return fail(400, "Fill in every owner detail.");
      if (!/^\+\d{10,15}$/.test(contact.phone)) return fail(400, "Phone must look like +254712345678.");
      if (!/^[A-Z]{2}$/.test(contact.country)) return fail(400, "Country is two letters, e.g. KE.");
      await query(
        `insert into settings (key, value) values ('registrant', $1)
         on conflict (key) do update set value = excluded.value`,
        [JSON.stringify(contact)]
      );
    } else {
      return fail(400, "Nothing to do.");
    }
    return res.status(200).json({ saved: true });
  } catch (error) {
    console.error(error);
    if (error.status === 401 || error.status === 403) {
      return fail(502, "Vercel rejected the domain token. The owner must replace VERCEL_TOKEN.");
    }
    return fail(500, "Server error. Please try again.");
  }
}

// api/auth/deriv/start.js
async function handler5(req, res) {
  try {
    const CLIENT_ID = "34ANBPdRnPmbX9aUifyUs";
    const REDIRECT_URI = `${(process.env.APP_URL || "https://botdforge.vercel.app").replace(/\/+$/, "")}/api/auth/deriv/callback`;
    const stateBytes = new Uint8Array(32);
    crypto.getRandomValues(stateBytes);
    const state = Array.from(stateBytes).map((byte) => byte.toString(16).padStart(2, "0")).join("");
    const verifierBytes = new Uint8Array(64);
    crypto.getRandomValues(verifierBytes);
    const allowedChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    let codeVerifier = "";
    for (const byte of verifierBytes) {
      codeVerifier += allowedChars[byte % allowedChars.length];
    }
    const hash = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(codeVerifier)
    );
    const codeChallenge = Buffer.from(hash).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const stateCookie = [
      `botforge_oauth_state=${encodeURIComponent(state)}`,
      "Path=/",
      "HttpOnly",
      "Secure",
      "SameSite=Lax",
      "Max-Age=600"
    ].join("; ");
    const verifierCookie = [
      `botforge_pkce_verifier=${encodeURIComponent(codeVerifier)}`,
      "Path=/",
      "HttpOnly",
      "Secure",
      "SameSite=Lax",
      "Max-Age=600"
    ].join("; ");
    const authUrl = new URL(
      "https://auth.deriv.com/oauth2/auth"
    );
    authUrl.searchParams.set(
      "response_type",
      "code"
    );
    authUrl.searchParams.set(
      "client_id",
      CLIENT_ID
    );
    authUrl.searchParams.set(
      "redirect_uri",
      REDIRECT_URI
    );
    authUrl.searchParams.set(
      "scope",
      "trade"
    );
    authUrl.searchParams.set(
      "state",
      state
    );
    authUrl.searchParams.set(
      "code_challenge",
      codeChallenge
    );
    authUrl.searchParams.set(
      "code_challenge_method",
      "S256"
    );
    res.setHeader("Set-Cookie", [
      stateCookie,
      verifierCookie
    ]);
    return res.redirect(
      302,
      authUrl.toString()
    );
  } catch (error) {
    console.error(
      "BotForge Deriv OAuth start error:",
      error
    );
    return res.status(500).send(
      "Unable to start Deriv authorization."
    );
  }
}

// api/auth/deriv/callback.js
function escapeHtml(value) {
  return String(value || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
}
function parseCookies(req) {
  const cookieHeader = req.headers.cookie || "";
  const cookies = {};
  cookieHeader.split(";").forEach((cookie2) => {
    const parts = cookie2.trim().split("=");
    if (parts.length >= 2) {
      const name = parts.shift();
      const value = parts.join("=");
      try {
        cookies[name] = decodeURIComponent(value);
      } catch {
        cookies[name] = value;
      }
    }
  });
  return cookies;
}
function clearCookie(name) {
  return [
    `${name}=`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
    "Max-Age=0"
  ].join("; ");
}
async function handler6(req, res) {
  try {
    const CLIENT_ID = "34ANBPdRnPmbX9aUifyUs";
    const REDIRECT_URI = `${appUrl()}/api/auth/deriv/callback`;
    const {
      code,
      state,
      error,
      error_description
    } = req.query;
    if (error) {
      return res.status(400).send(`
        <html>

          <head>
            <title>BotForge - Deriv Login Error</title>

            <meta
              name="viewport"
              content="width=device-width,initial-scale=1"
            >
          </head>

          <body style="
            margin:0;
            background:#060A1A;
            color:white;
            font-family:Arial,sans-serif;
            display:flex;
            align-items:center;
            justify-content:center;
            min-height:100vh;
            text-align:center;
          ">

            <div style="
              width:90%;
              max-width:500px;
              padding:30px;
              background:#10152b;
              border-radius:18px;
            ">

              <h2 style="color:#ff5c7a;">
                Deriv Login Error
              </h2>

              <p>
                ${escapeHtml(error)}
              </p>

              <p style="color:#aaa;">
                ${escapeHtml(
        error_description || ""
      )}
              </p>

            </div>

          </body>

        </html>
      `);
    }
    const cookies = parseCookies(req);
    const savedState = cookies.botforge_oauth_state;
    const codeVerifier = cookies.botforge_pkce_verifier;
    if (!state || !savedState || state !== savedState) {
      return res.status(400).send(`
        <html>

          <body style="
            margin:0;
            background:#060A1A;
            color:white;
            font-family:Arial;
            text-align:center;
            padding:40px;
          ">

            <h2>
              OAuth State Error
            </h2>

            <p style="color:#ff6b81;">
              OAuth security verification failed.
            </p>

            <p style="color:#aaa;">
              Please start Deriv login again.
            </p>

          </body>

        </html>
      `);
    }
    if (!code) {
      return res.status(400).send(
        "Missing Deriv authorization code."
      );
    }
    if (!codeVerifier) {
      return res.status(400).send(
        "PKCE verifier missing."
      );
    }
    const tokenResponse = await fetch(
      "https://auth.deriv.com/oauth2/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: CLIENT_ID,
          code,
          code_verifier: codeVerifier,
          redirect_uri: REDIRECT_URI
        })
      }
    );
    const tokenData = await tokenResponse.json();
    if (!tokenResponse.ok || !tokenData.access_token) {
      console.error(
        "Deriv token exchange failed:",
        tokenData
      );
      return res.status(400).send(`
        <html>

          <body style="
            margin:0;
            background:#060A1A;
            color:white;
            font-family:Arial;
            text-align:center;
            padding:40px;
          ">

            <h2>
              Deriv Token Exchange Failed
            </h2>

            <p style="color:#ff6b81;">
              ${escapeHtml(
        tokenData.error || "Unknown error"
      )}
            </p>

            <p style="color:#aaa;">
              ${escapeHtml(
        tokenData.error_description || ""
      )}
            </p>

          </body>

        </html>
      `);
    }
    const accessToken = tokenData.access_token;
    const expiresIn = Number(
      tokenData.expires_in || 3600
    );
    const accountResponse = await fetch(
      "https://api.derivws.com/trading/v1/options/accounts",
      {
        method: "GET",
        headers: {
          "Authorization": `Bearer ${accessToken}`
        }
      }
    );
    const accountData = await accountResponse.json();
    if (!accountResponse.ok) {
      console.error(
        "Deriv account lookup failed:",
        accountData
      );
      return res.status(400).send(`
        <html>

          <body style="
            margin:0;
            background:#060A1A;
            color:white;
            font-family:Arial;
            text-align:center;
            padding:40px;
          ">

            <h2>
              Could Not Read Deriv Account
            </h2>

            <p style="color:#ff6b81;">
              Deriv authorization succeeded,
              but BotForge could not read
              your Deriv account.
            </p>

          </body>

        </html>
      `);
    }
    const accounts = Array.isArray(accountData.data) ? accountData.data : accountData.data ? [accountData.data] : [];
    if (!accounts.length) {
      return res.status(400).send(`
        <html>

          <body style="
            margin:0;
            background:#060A1A;
            color:white;
            font-family:Arial;
            text-align:center;
            padding:40px;
          ">

            <h2>
              No Deriv Account Found
            </h2>

            <p style="color:#ff6b81;">
              BotForge could not find
              a Deriv account.
            </p>

          </body>

        </html>
      `);
    }
    const derivAccount = accounts[0];
    const derivAccountId = derivAccount.account_id || derivAccount.loginid || derivAccount.id;
    const accountType = derivAccount.account_type || derivAccount.type || "unknown";
    if (!derivAccountId) {
      console.error(
        "Deriv account ID missing:",
        derivAccount
      );
      return res.status(400).send(`
        <html>

          <body style="
            margin:0;
            background:#060A1A;
            color:white;
            font-family:Arial;
            text-align:center;
            padding:40px;
          ">

            <h2>
              Deriv Account ID Missing
            </h2>

            <p style="color:#aaa;">
              Authorization succeeded but
              BotForge could not identify
              your Deriv account.
            </p>

          </body>

        </html>
      `);
    }
    console.log(
      "Deriv account:",
      derivAccountId
    );
    const current = await getUser(req);
    const [owner] = await query(
      "select user_id from deriv_connections where deriv_account_id = $1",
      [String(derivAccountId)]
    );
    if (current && owner && owner.user_id !== current.id) {
      return res.status(409).send("This Deriv account is already linked to another BotForge user.");
    }
    let userId = current?.id || owner?.user_id;
    if (!userId) {
      const [created] = await query(
        "insert into users (full_name) values ($1) returning id",
        [String(derivAccountId)]
      );
      userId = created.id;
    }
    const [linked] = await query(
      `insert into deriv_connections (user_id, deriv_account_id, account_type) values ($1, $2, $3)
       on conflict (user_id) do update set account_type = excluded.account_type, connected = true, updated_at = now()
       where deriv_connections.deriv_account_id = excluded.deriv_account_id
       returning user_id`,
      [userId, String(derivAccountId), String(accountType)]
    );
    if (!linked) {
      return res.status(409).send("Your BotForge account is already linked to a different Deriv account.");
    }
    const encryptedToken = encrypt(accessToken);
    const tokenExpiresAt = new Date(
      Date.now() + expiresIn * 1e3
    ).toISOString();
    await query(
      `insert into deriv_tokens (user_id, access_token_encrypted, expires_at) values ($1, $2, $3)
       on conflict (user_id) do update set access_token_encrypted = excluded.access_token_encrypted,
       expires_at = excluded.expires_at, updated_at = now()`,
      [userId, encryptedToken, tokenExpiresAt]
    );
    if (!current) await createSession(
      userId,
      res
    );
    const existingSetCookie = res.getHeader("Set-Cookie");
    const sessionCookies = Array.isArray(existingSetCookie) ? existingSetCookie : existingSetCookie ? [existingSetCookie] : [];
    res.setHeader(
      "Set-Cookie",
      [
        ...sessionCookies,
        clearCookie(
          "botforge_oauth_state"
        ),
        clearCookie(
          "botforge_pkce_verifier"
        )
      ]
    );
    return res.redirect(
      302,
      `${appUrl()}/`
    );
  } catch (error) {
    console.error(
      "BotForge Deriv callback error:",
      error
    );
    return res.status(500).send(`
      <html>

        <head>

          <title>
            BotForge Error
          </title>

          <meta
            name="viewport"
            content="width=device-width,initial-scale=1"
          >

        </head>


        <body style="
          margin:0;
          background:#060A1A;
          color:white;
          font-family:Arial,sans-serif;
          display:flex;
          align-items:center;
          justify-content:center;
          min-height:100vh;
          text-align:center;
        ">


          <div style="
            width:90%;
            max-width:500px;
            padding:30px;
            background:#10152b;
            border-radius:18px;
          ">


            <h2 style="
              color:#ff5c7a;
            ">
              BotForge Server Error
            </h2>


            <p style="
              color:#aaa;
            ">
              Something went wrong while
              connecting your Deriv account.
            </p>


            <p style="
              color:#666;
              font-size:12px;
            ">
              Check the Vercel function logs
              for the technical error.
            </p>


          </div>


        </body>

      </html>
    `);
  }
}

// lib/split.js
function split(totalCents) {
  const creator = Math.floor(totalCents * 80 / 100);
  return { total: totalCents, creator, platform: totalCents - creator };
}

// lib/themes.js
var THEMES = {
  "Midnight Purple": { bg: "#060a1a", card: "#10152b", primary: "#7C3AED", secondary: "#6366F1" },
  "Emerald": { bg: "#06140f", card: "#0e241c", primary: "#10b981", secondary: "#34d399" },
  "Sunset": { bg: "#1a0d0a", card: "#2b1711", primary: "#f97316", secondary: "#f43f5e" },
  "Ocean": { bg: "#04121f", card: "#0b2136", primary: "#0ea5e9", secondary: "#22d3ee" },
  "Dacktheme": { bg: "#0f172a", card: "#1e293b", primary: "#3b82f6", secondary: "#8b5cf6" }
};

// api/sites.js
var SUB2 = /^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$/;
var HEX = /^#[0-9a-f]{6}$/i;
var text = (v, max) => String(v || "").slice(0, max);
function clean(site) {
  const settings = site.settings || {};
  const theme = Object.hasOwn(THEMES, settings.theme) ? settings.theme : "Midnight Purple";
  return {
    id: text(site.id, 60),
    name: text(site.name, 60),
    title: text(site.title, 100),
    domain: text(site.domain, 100),
    subdomain: text(site.subdomain, 30).toLowerCase(),
    platform: text(site.platform, 30),
    markup: Math.min(3, Math.max(0, Number(site.markup) || 0)),
    status: site.status === "deployed" ? "deployed" : "draft",
    createdAt: text(site.createdAt, 30),
    settings: {
      ...settings,
      theme,
      primary: HEX.test(settings.primary) ? settings.primary : THEMES[theme].primary,
      secondary: HEX.test(settings.secondary) ? settings.secondary : THEMES[theme].secondary
    }
  };
}
async function handler7(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const fail = (code, error) => res.status(code).json({ error });
  try {
    const user = await getUser(req);
    if (!user) return fail(401, "Please log in.");
    const admin = isAdmin(user);
    if (req.method === "GET") {
      const sites = await query("select data from sites where user_id = $1", [user.id]);
      const rows = await query(
        `select c.site_id, c.month, c.total_cents, c.paid, s.subdomain from commissions c
         join sites s on s.id = c.site_id ${admin ? "" : "where s.user_id = $1"} order by c.month desc`,
        admin ? [] : [user.id]
      );
      return res.status(200).json({
        admin,
        sites: sites.map((r) => JSON.parse(r.data)),
        earnings: rows.map((r) => ({
          subdomain: r.subdomain,
          month: r.month,
          paid: r.paid,
          ...split(Number(r.total_cents))
        }))
      });
    }
    if (req.method !== "POST" || !String(req.headers["content-type"]).startsWith("application/json")) {
      return fail(405, "Method not allowed.");
    }
    if (req.body?.commission) {
      if (!admin) return fail(403, "Admin only.");
      const { subdomain, month, amount, paid } = req.body.commission;
      const cents = Math.round(Number(amount) * 100);
      if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month) || !(cents >= 0 && cents <= 1e11)) {
        return fail(400, "Enter a month (YYYY-MM) and an amount.");
      }
      const [site2] = await query("select id from sites where subdomain = $1", [text(subdomain, 30)]);
      if (!site2) return fail(404, "No site with that subdomain.");
      await query(
        `insert into commissions (site_id, month, total_cents, paid) values ($1, $2, $3, $4)
         on conflict (site_id, month) do update set total_cents = excluded.total_cents, paid = excluded.paid`,
        [site2.id, month, cents, Boolean(paid)]
      );
      return res.status(200).json(split(cents));
    }
    if (!req.body?.site) return fail(400, "Nothing to save.");
    const site = clean(req.body.site);
    if (!site.id || !site.name) return fail(400, "Enter a site name.");
    if (!SUB2.test(site.subdomain)) return fail(400, "Subdomain: 3-30 letters, numbers or hyphens.");
    const [taken] = await query(
      "select id from sites where subdomain = $1 and id <> $2",
      [site.subdomain, site.id]
    );
    if (taken) return fail(409, "That subdomain is taken.");
    const [order] = await query("select user_id, status from subdomains where name = $1", [site.subdomain]);
    if (order && order.user_id !== user.id) return fail(409, "That subdomain is taken.");
    const [own] = await query(
      "select 1 as ok from domain_orders where user_id = $1 and site = $2 and status = 'active'",
      [user.id, site.subdomain]
    );
    if (site.status === "deployed" && !admin && order?.status !== "active" && !own) {
      return fail(402, "Buy this subdomain under Domains before publishing.");
    }
    const [saved] = await query(
      `insert into sites (id, user_id, subdomain, data) values ($1, $2, $3, $4)
       on conflict (id) do update set subdomain = excluded.subdomain, data = excluded.data
       where sites.user_id = excluded.user_id returning id`,
      [site.id, user.id, site.subdomain, JSON.stringify(site)]
    );
    if (!saved) return fail(403, "Not your site.");
    return res.status(200).json({ saved: true });
  } catch (error) {
    console.error(error);
    return fail(500, "Server error. Please try again.");
  }
}

// api/site.js
var esc = (v) => String(v).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
async function handler8(req, res) {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  try {
    let row;
    if (req.query.name) {
      [row] = await query("select data from sites where subdomain = $1", [String(req.query.name)]);
    } else {
      const host = String(req.headers.host || "").toLowerCase().replace(/^www\./, "");
      const [order] = await query("select user_id, site from domain_orders where domain = $1 and status = 'active'", [host]);
      if (!order) return res.redirect(302, appUrl());
      [row] = await query("select data from sites where subdomain = $1 and user_id = $2", [order.site, order.user_id]);
    }
    const site = row && JSON.parse(row.data);
    if (!site || site.status !== "deployed") return res.status(404).send("<h1>Site not found</h1>");
    const t = THEMES[site.settings.theme];
    return res.status(200).send(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(site.title || site.name)}</title></head>
<body style="margin:0;font:13px system-ui;background:${t.bg};color:#fff;text-align:center;padding:40px 14px">
<div style="max-width:380px;margin:auto;background:${t.card};border-radius:12px;padding:20px;border-top:4px solid ${site.settings.primary}">
<h1 style="font-size:19px;color:${site.settings.secondary}">${esc(site.name)}</h1>
<p>${esc(site.title)}</p><p style="opacity:.6;font-size:11px">Trading opens soon.</p></div></body></html>`);
  } catch (error) {
    console.error(error);
    return res.status(500).send("<h1>Server error</h1>");
  }
}

// entry.js
var routes = {
  "realdomains": handler4,
  "pay/callback": handler3,
  "domains": handler2,
  "auth/delete": delete_default,
  "auth/deriv/token": token_default,
  "auth/register": register_default,
  "auth/login": login_default,
  "auth/logout": logout_default,
  "auth/session": session_default,
  "auth/password": password_default,
  "auth/google/start": start_default,
  "auth/google/callback": callback_default,
  "auth/deriv/start": handler5,
  "auth/deriv/callback": handler6,
  "sites": handler7,
  "site": handler8
};
function handler9(req, res) {
  const route = routes[[].concat(req.query.__path || []).join("/")];
  if (!route) return res.status(404).json({ error: "Not found." });
  return route(req, res);
}
export {
  handler9 as default
};
