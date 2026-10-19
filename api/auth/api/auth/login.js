import { supabaseAdmin } from "../lib/supabase.js";
import { getCurrentUser } from "../lib/session.js";

export default async function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({
      error: "Method not allowed."
    });
  }

  try {
    const session = await getCurrentUser(req);

    if (!session) {
      return res.status(200).json({
        authenticated: false
      });
    }

    const { data: profile, error: profileError } =
      await supabaseAdmin
        .from("profiles")
        .select("id,email,full_name,role,created_at")
        .eq("id", session.userId)
        .maybeSingle();

    if (profileError) {
      console.error("BotForge profile error:", profileError);

      return res.status(500).json({
        authenticated: false,
        error: "Unable to load user profile."
      });
    }

    const { data: derivConnection, error: derivError } =
      await supabaseAdmin
        .from("deriv_connections")
        .select("deriv_account_id,account_type,connected")
        .eq("user_id", session.userId)
        .maybeSingle();

    if (derivError) {
      console.error("Deriv connection lookup error:", derivError);
    }

    return res.status(200).json({
      authenticated: true,
      user: {
        id: profile?.id || session.userId,
        email: profile?.email || null,
        full_name: profile?.full_name || null,
        role: profile?.role || "user",
        created_at: profile?.created_at || null
      },
      deriv: {
        connected: derivConnection?.connected || false,
        account_id: derivConnection?.deriv_account_id || null,
        account_type: derivConnection?.account_type || null
      },
      session: {
        expires_at: session.expiresAt || null
      }
    });
  } catch (error) {
    console.error("BotForge session error:", error);

    return res.status(500).json({
      authenticated: false,
      error: "Session service unavailable."
    });
  }
}
