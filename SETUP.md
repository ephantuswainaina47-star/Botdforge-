# BotForge v2 setup

1. **Database:** Vercel > botdforge project > Storage > Create Database > Neon (Postgres) > Free, and connect it.
   This adds DATABASE_URL. Tables are created automatically on first use.
2. **Environment variables** (Settings > Environment Variables):
   - ENCRYPTION_KEY: any random text of 32+ characters
   - APP_URL: https://botdforge.vercel.app
3. **Google login:** Google Cloud Console > Credentials > OAuth client ID (Web application).
   Redirect URI: https://botdforge.vercel.app/api/auth/google/callback
   Then add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in Vercel.
4. **Publish** to the botdforge project and redeploy after adding variables.

Notes
- Old Supabase accounts are not copied over; users sign up again.
- There is no "forgot password" yet (it needs an email service). Google users can set a password in Settings.
- Emails are not verified at sign-up.

## Sites and commission
- Published sites are at https://botdforge.vercel.app/s/<subdomain>. Real subdomains need your own domain.
- Add ADMIN_EMAIL (your Google email) in Vercel, then log in with Google to record commission under Earnings.
- Creators keep 80%, you keep 20%. Paying creators is done by you, outside the site.
