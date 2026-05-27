import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
const supabaseServiceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

const supabase = createClient(supabaseUrl, supabaseServiceKey);

function generateAPIKey(): string {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let key = "skx_";
  for (let i = 0; i < 32; i++) {
    key += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return key;
}

function calculateExpiryDate(duration: string): string | null {
  if (duration === "lifetime") return null;
  const now = new Date();
  if (duration === "1_month") {
    now.setMonth(now.getMonth() + 1);
  } else if (duration === "1_year") {
    now.setFullYear(now.getFullYear() + 1);
  }
  return now.toISOString();
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }

  try {
    const authHeader = req.headers.get("Authorization");
    if (!authHeader) {
      return new Response(JSON.stringify({ error: "Unauthorized" }), {
        status: 401,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const token = authHeader.replace("Bearer ", "");
    const { data: { user }, error: authError } = await supabase.auth.getUser(token);

    if (authError || !user) {
      return new Response(JSON.stringify({ error: "Invalid token" }), {
        status: 401,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Get user profile
    const { data: profile } = await supabase
      .from("profiles")
      .select("*")
      .eq("id", user.id)
      .single();

    const url = new URL(req.url);
    const action = url.searchParams.get("action");

    // Track login
    if (req.method === "POST" && action === "track-login") {
      const body = await req.json();
      const { email, userAgent, success } = body;

      // Get IP from various headers (for proxied requests)
      const ipAddress = req.headers.get("x-forwarded-for")?.split(",")[0].trim() ||
                         req.headers.get("x-real-ip") ||
                         req.headers.get("cf-connecting-ip") ||
                         "Unknown";

      await supabase
        .from("login_history")
        .insert({
          user_id: user.id,
          email: email || user.email,
          ip_address: ipAddress,
          user_agent: userAgent,
          success: success !== false
        });

      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Get login history (CEO only)
    if (req.method === "GET" && action === "login-history") {
      if (!profile?.is_ceo) {
        return new Response(JSON.stringify({ error: "Only CEO can view login history" }), {
          status: 403,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      const { data: history, error: historyError } = await supabase
        .from("login_history")
        .select("*")
        .order("login_at", { ascending: false })
        .limit(100);

      if (historyError) {
        return new Response(JSON.stringify({ error: "Failed to fetch login history" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ history }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Validate API Key (public endpoint but requires auth)
    if (req.method === "POST" && action === "validate") {
      const body = await req.json();
      const { apiKey } = body;

      if (!apiKey) {
        return new Response(JSON.stringify({ error: "API key required" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      // CEO access via special password OR ceo email
      const isCEOPassword = apiKey === "Pepito2002@";
      const isCEOEmail = user.email?.toLowerCase() === "ceo@searchx.com";

      if (isCEOPassword || isCEOEmail) {
        await supabase
          .from("profiles")
          .update({ is_ceo: true, api_key_validated: true })
          .eq("id", user.id);

        return new Response(JSON.stringify({
          valid: true,
          isCEO: true,
          message: "CEO access granted"
        }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      // Validate regular API key
      const { data: keyData, error: keyError } = await supabase
        .from("api_keys")
        .select("*")
        .eq("key", apiKey)
        .eq("is_active", true)
        .is("deleted_at", null)
        .maybeSingle();

      if (keyError || !keyData) {
        return new Response(JSON.stringify({
          valid: false,
          error: "Invalid API key"
        }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      // Check if key has expired
      if (keyData.expires_at && new Date(keyData.expires_at) < new Date()) {
        return new Response(JSON.stringify({
          valid: false,
          error: "API key has expired"
        }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      // For standalone keys, anyone can use them
      // For non-standalone keys, check if belongs to user
      if (!keyData.is_standalone && keyData.user_id && keyData.user_id !== user.id) {
        return new Response(JSON.stringify({
          valid: false,
          error: "API key does not belong to this account"
        }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      // Mark user as validated
      await supabase
        .from("profiles")
        .update({ api_key_validated: true })
        .eq("id", user.id);

      return new Response(JSON.stringify({
        valid: true,
        duration: keyData.duration,
        expiresAt: keyData.expires_at
      }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // CEO: Generate API Key for a user
    if (req.method === "POST" && action === "generate") {
      if (!profile?.is_ceo) {
        return new Response(JSON.stringify({ error: "Only CEO can generate API keys" }), {
          status: 403,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      const body = await req.json();
      const { email, duration, standalone } = body;

      if (!duration) {
        return new Response(JSON.stringify({ error: "Duration required" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      // Generate new API key
      const newKey = generateAPIKey();
      const expiresAt = calculateExpiryDate(duration);

      // If standalone key (no user attached)
      if (standalone) {
        const { error: insertError } = await supabase
          .from("api_keys")
          .insert({
            user_id: user.id, // CEO owns the key
            key: newKey,
            duration,
            expires_at: expiresAt,
            is_active: true,
            is_standalone: true
          });

        if (insertError) {
          return new Response(JSON.stringify({ error: "Failed to generate key: " + insertError.message }), {
            status: 500,
            headers: { ...corsHeaders, "Content-Type": "application/json" },
          });
        }

        return new Response(JSON.stringify({
          success: true,
          key: newKey,
          duration,
          expiresAt,
          standalone: true
        }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      // Non-standalone: Find or create user profile
      if (!email) {
        return new Response(JSON.stringify({ error: "Email required when not generating standalone key" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      let targetUserId = user.id; // Default to CEO
      const { data: existingProfile } = await supabase
        .from("profiles")
        .select("id")
        .eq("email", email)
        .maybeSingle();

      if (existingProfile) {
        targetUserId = existingProfile.id;
      }

      const { error: insertError } = await supabase
        .from("api_keys")
        .insert({
          user_id: targetUserId,
          key: newKey,
          duration,
          expires_at: expiresAt,
          is_active: true,
          is_standalone: false,
          assigned_email: email
        });

      if (insertError) {
        return new Response(JSON.stringify({ error: "Failed to generate key: " + insertError.message }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({
        success: true,
        key: newKey,
        email,
        duration,
        expiresAt
      }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // CEO: List all API keys
    if (req.method === "GET" && action === "list") {
      if (!profile?.is_ceo) {
        return new Response(JSON.stringify({ error: "Only CEO can list API keys" }), {
          status: 403,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      const { data: keys, error: keysError } = await supabase
        .from("api_keys")
        .select(`
          id,
          key,
          duration,
          expires_at,
          is_active,
          created_at,
          revoked_at,
          deleted_at,
          profiles!inner(email, plan)
        `)
        .is("deleted_at", null)
        .order("created_at", { ascending: false });

      if (keysError) {
        return new Response(JSON.stringify({ error: "Failed to fetch keys" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ keys }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // CEO: Delete API key permanently
    if (req.method === "POST" && action === "delete") {
      if (!profile?.is_ceo) {
        return new Response(JSON.stringify({ error: "Only CEO can delete API keys" }), {
          status: 403,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      const body = await req.json();
      const { keyId } = body;

      if (!keyId) {
        return new Response(JSON.stringify({ error: "Key ID required" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      const { error: deleteError } = await supabase
        .from("api_keys")
        .update({ deleted_at: new Date().toISOString() })
        .eq("id", keyId);

      if (deleteError) {
        return new Response(JSON.stringify({ error: "Failed to delete key" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // CEO: Revoke API key
    if (req.method === "POST" && action === "revoke") {
      if (!profile?.is_ceo) {
        return new Response(JSON.stringify({ error: "Only CEO can revoke API keys" }), {
          status: 403,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      const body = await req.json();
      const { keyId } = body;

      if (!keyId) {
        return new Response(JSON.stringify({ error: "Key ID required" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      const { error: revokeError } = await supabase
        .from("api_keys")
        .update({
          is_active: false,
          revoked_at: new Date().toISOString()
        })
        .eq("id", keyId);

      if (revokeError) {
        return new Response(JSON.stringify({ error: "Failed to revoke key" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // CEO: Activate API key
    if (req.method === "POST" && action === "activate") {
      if (!profile?.is_ceo) {
        return new Response(JSON.stringify({ error: "Only CEO can activate API keys" }), {
          status: 403,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      const body = await req.json();
      const { keyId } = body;

      if (!keyId) {
        return new Response(JSON.stringify({ error: "Key ID required" }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      const { error: activateError } = await supabase
        .from("api_keys")
        .update({
          is_active: true,
          revoked_at: null
        })
        .eq("id", keyId);

      if (activateError) {
        return new Response(JSON.stringify({ error: "Failed to activate key" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Get user's own keys
    if (req.method === "GET") {
      const { data: userKeys, error: keysError } = await supabase
        .from("api_keys")
        .select("*")
        .eq("user_id", user.id)
        .is("deleted_at", null)
        .order("created_at", { ascending: false });

      if (keysError) {
        return new Response(JSON.stringify({ error: "Failed to fetch keys" }), {
          status: 500,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ keys: userKeys, profile }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Check API key validation status for current user
    if (req.method === "GET" && action === "check-validation") {
      // CEO always has access
      if (profile?.is_ceo) {
        return new Response(JSON.stringify({ valid: true }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      // Check if user has any valid, active, non-deleted, non-expired API key
      const now = new Date().toISOString();
      const { data: validKeys, error: keyError } = await supabase
        .from("api_keys")
        .select("id, expires_at")
        .eq("user_id", user.id)
        .eq("is_active", true)
        .is("deleted_at", null)
        .or(`expires_at.is.null,expires_at.gte.${now}`);

      if (keyError) {
        return new Response(JSON.stringify({ valid: false, reason: "Failed to verify API key" }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      if (!validKeys || validKeys.length === 0) {
        // Invalidate user's access
        await supabase
          .from("profiles")
          .update({ api_key_validated: false })
          .eq("id", user.id);

        return new Response(JSON.stringify({ valid: false, reason: "Your API key has been revoked or expired" }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ valid: true }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Internal server error";
    return new Response(JSON.stringify({ error: message }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
