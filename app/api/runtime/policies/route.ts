import { getAuthContext } from "../../../../lib/auth/server";
import { parseRuntimePolicies } from "../../../../lib/runtime-policy";
import { readRuntimePolicies, replaceRuntimePolicies } from "../../../../lib/runtime-store";

export const dynamic = "force-dynamic";

function responseJson(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

function sameOrigin(request: Request): boolean {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

export async function GET(request: Request) {
  try {
    const actor = await getAuthContext(request.headers);
    if (!actor) return responseJson({ error: "Authentification requise." }, 401);
    return responseJson({ policies: await readRuntimePolicies(actor.organizationId) });
  } catch {
    return responseJson({ error: "Les politiques Runtime n’ont pas pu être chargées." }, 500);
  }
}

export async function PUT(request: Request) {
  try {
    if (!sameOrigin(request)) return responseJson({ error: "Origine de requête refusée." }, 403);
    const actor = await getAuthContext(request.headers);
    if (!actor) return responseJson({ error: "Authentification requise." }, 401);
    if (actor.role !== "admin") return responseJson({ error: "Seul un administrateur peut modifier les politiques Runtime." }, 403);
    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > 100_000) return responseJson({ error: "Le pack de politiques est trop volumineux." }, 413);
    const value = JSON.parse(raw) as Record<string, unknown>;
    const policies = parseRuntimePolicies(value.policies);
    await replaceRuntimePolicies(actor.organizationId, policies);
    return responseJson({ policies });
  } catch (error) {
    const invalid = error instanceof SyntaxError || (error instanceof Error && error.message.includes("polic"));
    return responseJson(
      { error: invalid ? "Le pack de politiques Runtime est invalide." : "Les politiques n’ont pas pu être enregistrées." },
      invalid ? 400 : 500,
    );
  }
}
