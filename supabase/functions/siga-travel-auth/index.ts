import { createClient } from "npm:@supabase/supabase-js@2";

const PROJECT_URL = Deno.env.get("SUPABASE_URL") ?? "";
const ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY") ?? "";
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const ADMIN_IDS = new Set([
  "09ce87fb-ee13-44a5-9975-b32542169527",
  "2795f0ac-e6fa-4990-a275-b0e28767f5fb",
  "9ecd0144-fb9e-440b-94b1-0248f7be6e2f",
]);
const ALLOWED_ORIGINS = new Set([
  "https://ccj-0uii.onrender.com",
  "https://robert123art-cpu.github.io",
]);
const BASE_HEADERS = {
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
  "Content-Type": "application/json; charset=utf-8",
};
const admin = createClient(PROJECT_URL, SERVICE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
});
const authClient = createClient(PROJECT_URL, ANON_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
});

function headersFor(req: Request) {
  const headers = new Headers(BASE_HEADERS);
  const origin = req.headers.get("origin");
  if (origin && ALLOWED_ORIGINS.has(origin)) headers.set("Access-Control-Allow-Origin", origin);
  return headers;
}
function respond(req: Request, body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: headersFor(req) });
}
function normalizeUsername(value: unknown) {
  return String(value ?? "").trim().toLowerCase();
}
function syntheticEmail(username: string) {
  return username + "@ccj-login.invalid";
}
async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
function randomCode() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
async function actorFromRequest(req: Request) {
  const jwt = (req.headers.get("Authorization") ?? "").replace(/^Bearer\s+/i, "");
  if (!jwt) return null;
  const { data, error } = await authClient.auth.getUser(jwt);
  if (error || !data.user) return null;
  return data.user;
}
async function logEvent(input: Record<string, unknown>) {
  const { error } = await admin.from("ccj_access_events").insert(input);
  if (error) console.error("Travel registration audit log error", error.message);
}

async function enforceRegistrationRateLimit(req: Request) {
  const forwarded = req.headers.get("x-forwarded-for")?.split(",").map((value) => value.trim()).filter(Boolean);
  const sourceIp = (req.headers.get("cf-connecting-ip") ?? req.headers.get("x-real-ip") ?? forwarded?.at(-1) ?? "").trim();
  if (!sourceIp || sourceIp.length > 128) {
    return respond(req, { error: "Não foi possível validar a origem da solicitação. Tente novamente." }, 503);
  }
  const windowMs = 10 * 60 * 1000;
  const windowStartedAt = new Date(Math.floor(Date.now() / windowMs) * windowMs).toISOString();
  const ipHash = await sha256(`${SERVICE_KEY}:${sourceIp}`);
  const { data, error } = await admin.rpc("siga_travel_consume_registration_attempt", {
    p_ip_hash: ipHash,
    p_window_started_at: windowStartedAt,
    p_max_attempts: 20,
  });
  if (error) {
    console.error("Travel registration rate limit check failed", error.message);
    return respond(req, { error: "O cadastro está temporariamente indisponível. Tente novamente." }, 503);
  }
  if (data !== true) {
    return respond(req, { error: "Muitas tentativas de cadastro deste dispositivo. Aguarde alguns minutos e tente novamente." }, 429);
  }
  return null;
}

async function registerTraveler(req: Request, body: Record<string, unknown>) {
  const code = String(body.registration_code ?? "").trim();
  const username = normalizeUsername(body.username);
  const password = String(body.password ?? "");
  if (!/^[a-z0-9][a-z0-9._-]{2,29}$/.test(username)) {
    return respond(req, { error: "Escolha um ID de 3 a 30 caracteres, usando letras, números, ponto, hífen ou sublinhado." }, 400);
  }
  if (password.length < 10 || password.length > 72) {
    return respond(req, { error: "A senha pessoal deve ter entre 10 e 72 caracteres." }, 400);
  }
  if (code.length < 20 || code.length > 100) return respond(req, { error: "Senha provisória inválida ou dados incompletos." }, 400);

  const { data: codeRow, error: codeReadError } = await admin.from("siga_travel_registration_codes")
    .select("id,member_id,used_at,expires_at")
    .eq("code_hash", await sha256(code))
    .maybeSingle();
  if (codeReadError || !codeRow || codeRow.used_at || (codeRow.expires_at && new Date(codeRow.expires_at) <= new Date())) {
    return respond(req, { error: "Senha provisória inválida, expirada ou já utilizada." }, 400);
  }
  const { data: member, error: memberError } = await admin.from("members")
    .select("id,full_name,active").eq("id", codeRow.member_id).maybeSingle();
  if (memberError || !member || !member.active) {
    return respond(req, { error: "Este cadastro não está disponível para ativação." }, 400);
  }
  const { data: allowed, error: allowError } = await admin.from("siga_travel_authorized_members")
    .select("member_id").eq("member_id", member.id).eq("active", true).maybeSingle();
  if (allowError || !allowed) {
    return respond(req, { error: "Senha provisória inválida ou viajante não autorizado." }, 400);
  }
  const { data: existing } = await admin.from("ccj_member_accounts").select("id")
    .eq("member_id", member.id).maybeSingle();
  if (existing) return respond(req, { error: "Este viajante já possui uma conta. Procure a administração." }, 409);
  const { data: usernameTaken } = await admin.from("ccj_member_accounts").select("id")
    .eq("username", username).maybeSingle();
  if (usernameTaken) return respond(req, { error: "Este ID já está em uso. Escolha outro." }, 409);

  const { data: claimed, error: claimError } = await admin.from("siga_travel_registration_codes")
    .update({ used_at: new Date().toISOString() })
    .eq("id", codeRow.id).is("used_at", null).select("id").maybeSingle();
  if (claimError || !claimed) return respond(req, { error: "Senha provisória já utilizada ou indisponível." }, 409);

  const { data: created, error: createError } = await admin.auth.admin.createUser({
    email: syntheticEmail(username),
    password,
    email_confirm: true,
    user_metadata: { full_name: member.full_name },
    app_metadata: { role: "ccj_member", app: "ccj_digital", member_id: member.id },
  });
  if (createError || !created.user) {
    await admin.from("siga_travel_registration_codes").update({ used_at: null }).eq("id", codeRow.id);
    const message = createError?.message?.toLowerCase().includes("already")
      ? "Este ID já está em uso. Escolha outro."
      : "Não foi possível concluir o cadastro. Confira os dados e tente novamente.";
    return respond(req, { error: message }, 400);
  }

  const { error: accountError } = await admin.from("ccj_member_accounts").insert({
    member_id: member.id,
    auth_user_id: created.user.id,
    username,
    account_status: "active",
    failed_attempts: 0,
    must_change_password: false,
  });
  if (accountError) {
    await admin.auth.admin.deleteUser(created.user.id);
    await admin.from("siga_travel_registration_codes").update({ used_at: null }).eq("id", codeRow.id);
    console.error("Travel member account insert failed", accountError.message);
    return respond(req, { error: "Não foi possível concluir o cadastro. Tente novamente." }, 500);
  }
  await admin.from("siga_travel_registration_codes").update({ used_by_auth_user_id: created.user.id }).eq("id", codeRow.id);
  await logEvent({
    member_id: member.id,
    auth_user_id: created.user.id,
    username,
    event_type: "registration_succeeded",
    reason: "Cadastro pelo formulário de despesas de viagem.",
  });

  const { data: signed, error: signInError } = await authClient.auth.signInWithPassword({
    email: syntheticEmail(username),
    password,
  });
  if (signInError || !signed.session) {
    return respond(req, { registered: true, message: "Cadastro concluído. Entre com seu ID e senha." }, 201);
  }
  return respond(req, {
    registered: true,
    session: signed.session,
    user: { id: created.user.id, full_name: member.full_name, username, member_id: member.id },
  }, 201);
}

async function handleAdmin(req: Request, body: Record<string, unknown>, action: string) {
  const actor = await actorFromRequest(req);
  if (!actor || !ADMIN_IDS.has(actor.id)) {
    return respond(req, { error: "Somente os três administradores gerais podem executar esta ação." }, 403);
  }

  if (action === "list_travel_onboarding") {
    const { data: allowedRows, error: allowError } = await admin.from("siga_travel_authorized_members")
      .select("member_id").eq("active", true);
    if (allowError) return respond(req, { error: "Não foi possível consultar a lista autorizada." }, 500);
    const memberIds = (allowedRows ?? []).map((row) => Number(row.member_id));
    if (!memberIds.length) return respond(req, { members: [] });
    const [membersResult, accountsResult] = await Promise.all([
      admin.from("members").select("id,full_name,active").in("id", memberIds).eq("active", true),
      admin.from("ccj_member_accounts").select("member_id,auth_user_id,account_status,must_change_password").in("member_id", memberIds),
    ]);
    if (membersResult.error || accountsResult.error) return respond(req, { error: "Não foi possível consultar as contas autorizadas." }, 500);
    const accounts = new Map((accountsResult.data ?? []).map((row) => [Number(row.member_id), row]));
    const members = (membersResult.data ?? []).map((member) => {
      const account = accounts.get(Number(member.id));
      return {
        member_id: Number(member.id),
        full_name: member.full_name,
        account_status: account?.account_status ?? "registration_pending",
        has_account: !!account?.auth_user_id,
        must_change_password: !!account?.must_change_password,
        can_issue_password: !account,
      };
    }).sort((a, b) => a.full_name.localeCompare(b.full_name, "pt-BR"));
    return respond(req, { members });
  }

  if (action === "issue_travel_registration_code") {
    const memberId = Number(body.member_id);
    if (!Number.isSafeInteger(memberId) || memberId <= 0) return respond(req, { error: "Selecione um viajante válido." }, 400);
    const [allowResult, memberResult, accountResult] = await Promise.all([
      admin.from("siga_travel_authorized_members").select("member_id").eq("member_id", memberId).eq("active", true).maybeSingle(),
      admin.from("members").select("id,full_name,active").eq("id", memberId).maybeSingle(),
      admin.from("ccj_member_accounts").select("id").eq("member_id", memberId).maybeSingle(),
    ]);
    if (allowResult.error || memberResult.error || accountResult.error) return respond(req, { error: "Não foi possível validar o cadastro." }, 500);
    const member = memberResult.data;
    if (!allowResult.data || !member || !member.active) return respond(req, { error: "Viajante não autorizado ou inativo." }, 404);
    if (accountResult.data) return respond(req, { error: "Este viajante já tem uma conta. Use a recuperação de acesso." }, 409);
    const code = randomCode();
    const { error } = await admin.from("siga_travel_registration_codes").upsert({
      member_id: memberId,
      code_hash: await sha256(code),
      expires_at: new Date(Date.now() + 30 * 86400000).toISOString(),
      used_at: null,
      used_by_auth_user_id: null,
      created_by: actor.id,
    }, { onConflict: "member_id" });
    if (error) return respond(req, { error: "Não foi possível gerar a senha provisória." }, 500);
    await logEvent({
      member_id: memberId,
      event_type: "registration_code_issued",
      actor_auth_user_id: actor.id,
      reason: "Senha provisória de cadastro do formulário de despesas de viagem.",
    });
    return respond(req, { temporary_password: code, member: member.full_name, expires_in_days: 30 });
  }
  return respond(req, { error: "Ação administrativa desconhecida." }, 400);
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    const origin = req.headers.get("origin");
    if (origin && !ALLOWED_ORIGINS.has(origin)) return respond(req, { error: "Origem não autorizada." }, 403);
    return new Response("ok", { headers: headersFor(req) });
  }
  const origin = req.headers.get("origin");
  if (origin && !ALLOWED_ORIGINS.has(origin)) return respond(req, { error: "Origem não autorizada." }, 403);
  if (req.method !== "POST") return respond(req, { error: "Método não permitido." }, 405);
  const contentLength = Number(req.headers.get("content-length") ?? 0);
  if (contentLength > 4096) return respond(req, { error: "Requisição muito grande." }, 413);

  let body: Record<string, unknown>;
  try {
    const raw = await req.text();
    if (raw.length > 4096) return respond(req, { error: "Requisição muito grande." }, 413);
    body = JSON.parse(raw);
  } catch {
    return respond(req, { error: "Requisição inválida." }, 400);
  }
  const action = String(body.action ?? "");
  try {
    if (action === "register_travel") {
      const rateLimitResponse = await enforceRegistrationRateLimit(req);
      if (rateLimitResponse) return rateLimitResponse;
      return await registerTraveler(req, body);
    }
    if (action === "list_travel_onboarding" || action === "issue_travel_registration_code") {
      return await handleAdmin(req, body, action);
    }
    return respond(req, { error: "Ação desconhecida." }, 400);
  } catch (error) {
    console.error("Travel registration function error", error);
    return respond(req, { error: "Não foi possível concluir a operação. Tente novamente." }, 500);
  }
});

