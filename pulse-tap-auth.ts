// Supabase Edge Functions → pulse-tap-auth → index.ts
// 로그인 전에 호출하는 함수이므로 이 함수의 Verify JWT 설정은 끕니다.
import { createClient } from "npm:@supabase/supabase-js@2.121.0";

const url = Deno.env.get("SUPABASE_URL")!;
const publishable = JSON.parse(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS") || "{}");
const secrets = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}");
const secret = secrets.default || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
const publicKey = publishable.default || Deno.env.get("SUPABASE_ANON_KEY");
const options = { auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false } };
const headers = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "apikey,content-type,authorization,x-client-info",
  "Cache-Control": "no-store",
};

function failure(code: string, status = 400) {
  return Response.json({ code }, { status, headers });
}

function clean(value: unknown) {
  return typeof value === "string" ? value.trim().normalize("NFC") : "";
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers });
  if (req.method !== "POST") return failure("method", 405);
  if (!secret || !publicKey) return failure("setup", 503);
  if (!req.headers.get("content-type")?.includes("application/json")) return failure("invalid");
  const body = await req.json().catch(() => null);
  const action = body?.action;
  const loginId = clean(body?.loginId).toLowerCase();
  const password = body?.password;
  if (!["login", "signup", "link"].includes(action)) return failure("invalid");
  if (!/^[가-힣a-z0-9_]{3,20}$/.test(loginId)) return failure("invalid_id");
  if (typeof password !== "string" || !password || password.length > 128) return failure("invalid");

  // Keep the administrative client separate from the user session.
  const admin = createClient(url, secret, options);
  const client = createClient(url, publicKey, options);
  try {
    const { data: record, error: lookupError } = await admin.from("pulse_tap_logins")
      .select("user_id").eq("login_id", loginId).maybeSingle();
    if (lookupError) return failure("setup", 503);
    let email: string;
    let expectedUser: string | undefined;
    if (action === "signup") {
      const nickname = clean(body.nickname);
      if (!/^[가-힣ㄱ-ㅎㅏ-ㅣa-zA-Z0-9_]{1,12}$/.test(nickname)) return failure("nickname");
      if (password.length < 8 || new TextEncoder().encode(password).length > 72) return failure("weak_password");
      if (record) return failure("taken", 409);
      // Auth uses a random internal identifier. The player never needs a mailbox.
      email = crypto.randomUUID() + "@players.invalid";
      const { data, error } = await admin.auth.admin.createUser({
        email, password, email_confirm: true,
        user_metadata: { nickname }, app_metadata: { pulse_tap_id: loginId }
      });
      if (error) {
        if (error.status === 429) return failure("slow_down", 429);
        if (error.code === "weak_password") return failure("weak_password");
        return failure("signup_failed", 409);
      }
      expectedUser = data.user.id;
    } else if (action === "link") {
      email = clean(body.legacyEmail);
      if (!email || email.length > 254 || !email.includes("@")) return failure("invalid_credentials", 401);
    } else {
      if (!record) return failure("invalid_credentials", 401);
      const { data, error } = await admin.auth.admin.getUserById(record.user_id);
      if (error || !data.user?.email) return failure("invalid_credentials", 401);
      expectedUser = record.user_id;
      email = data.user.email;
    }

    const { data, error } = await client.auth.signInWithPassword({ email, password });
    if (error?.status === 429) return failure("slow_down", 429);
    if (error?.code === "email_not_confirmed") return failure("unconfirmed", 401);
    if (error || !data.session || (expectedUser && data.user.id !== expectedUser)) {
      return failure("invalid_credentials", 401);
    }
    if (action === "link" && record?.user_id !== data.user.id) {
      const { error: linkError } = await admin.from("pulse_tap_logins")
        .insert({ login_id: loginId, user_id: data.user.id });
      if (linkError) {
        await client.auth.signOut({ scope: "local" });
        return linkError.code === "23505" ? failure("link_conflict", 409) : failure("setup", 503);
      }
    }
    return Response.json({
      access_token: data.session.access_token,
      refresh_token: data.session.refresh_token
    }, { headers });
  } catch {
    return failure("unavailable", 503);
  }
});
