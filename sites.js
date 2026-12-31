import { query } from "../lib/db.js";
import { getUser } from "../lib/session.js";
import { split } from "../lib/split.js";
import { THEMES } from "../lib/themes.js";

const SUB = /^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$/;
const HEX = /^#[0-9a-f]{6}$/i;
const text = (v, max) => String(v || "").slice(0, max);

// Admin = the ADMIN_EMAIL account, proven through Google login.
const isAdmin = user =>
  Boolean(process.env.ADMIN_EMAIL) && user.email_verified &&
  user.email === process.env.ADMIN_EMAIL.trim().toLowerCase();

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

export default async function handler(req, res) {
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
        sites: sites.map(r => JSON.parse(r.data)),
        earnings: rows.map(r => ({
          subdomain: r.subdomain, month: r.month, paid: r.paid, ...split(Number(r.total_cents))
        }))
      });
    }

    if (req.method !== "POST" || !String(req.headers["content-type"]).startsWith("application/json")) {
      return fail(405, "Method not allowed.");
    }

    // Admin records what Deriv paid for one site in one month.
    if (req.body?.commission) {
      if (!admin) return fail(403, "Admin only.");
      const { subdomain, month, amount, paid } = req.body.commission;
      const cents = Math.round(Number(amount) * 100);
      if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month) || !(cents >= 0 && cents <= 1e11)) {
        return fail(400, "Enter a month (YYYY-MM) and an amount.");
      }
      const [site] = await query("select id from sites where subdomain = $1", [text(subdomain, 30)]);
      if (!site) return fail(404, "No site with that subdomain.");
      await query(
        `insert into commissions (site_id, month, total_cents, paid) values ($1, $2, $3, $4)
         on conflict (site_id, month) do update set total_cents = excluded.total_cents, paid = excluded.paid`,
        [site.id, month, cents, Boolean(paid)]
      );
      return res.status(200).json(split(cents));
    }

    if (!req.body?.site) return fail(400, "Nothing to save.");
    const site = clean(req.body.site);
    if (!site.id || !site.name) return fail(400, "Enter a site name.");
    if (!SUB.test(site.subdomain)) return fail(400, "Subdomain: 3-30 letters, numbers or hyphens.");
    const [taken] = await query(
      "select id from sites where subdomain = $1 and id <> $2", [site.subdomain, site.id]
    );
    if (taken) return fail(409, "That subdomain is taken.");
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
