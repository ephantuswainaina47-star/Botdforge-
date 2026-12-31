import { query } from "../lib/db.js";
import { THEMES } from "../lib/themes.js";

const esc = v => String(v).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);

// Public page of a published site: /s/<subdomain>
export default async function handler(req, res) {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  try {
    const [row] = await query("select data from sites where subdomain = $1", [String(req.query.name || "")]);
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
