
const { createClient } = require("@supabase/supabase-js");

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_PUBLISHABLE_KEY,
  {
    auth: {
      persistSession: false,
      autoRefreshToken: false
    }
  }
);

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  try {
    const token = req.body?.access_token;

    if (
      typeof token !== "string" ||
      token.length < 20 ||
      token.length > 10000
    ) {
      return res.status(400).json({
        error: "A valid access token is required."
      });
    }

    const { data, error } =
      await supabase.auth.getUser(token);

    if (error || !data?.user) {
      return res.status(401).json({
        error: "Supabase session is invalid or expired."
      });
    }

    const secure =
      process.env.NODE_ENV === "production";

    res.setHeader(
      "Set-Cookie",
      "bf_access_token=" +
        encodeURIComponent(token) +
        "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600"
    );

    return res.status(200).json({
      authenticated: true,
      user: {
        id: data.user.id,
        email: data.user.email
      }
    });
  } catch (error) {
    console.error("Auth login error:", error.message);

    return res.status(500).json({
      error: "Unable to create backend session."
    });
  }
};
