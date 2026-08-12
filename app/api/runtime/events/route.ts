import { ensureAiSecuritySchema, getD1 } from "../../../../db";
import { getAuthContext } from "../../../../lib/auth/server";
import { readRuntimeEvents } from "../../../../lib/runtime-store";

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
    const limit = Number(new URL(request.url).searchParams.get("limit") ?? "100");
    return responseJson({ events: await readRuntimeEvents(actor.organizationId, limit) });
  } catch {
    return responseJson({ error: "Les événements Runtime n’ont pas pu être chargés." }, 500);
  }
}

export async function DELETE(request: Request) {
  try {
    if (!sameOrigin(request)) return responseJson({ error: "Origine de requête refusée." }, 403);
    const actor = await getAuthContext(request.headers);
    if (!actor) return responseJson({ error: "Authentification requise." }, 401);
    if (actor.role !== "admin") return responseJson({ error: "Seul un administrateur peut effacer le journal Runtime." }, 403);
    await ensureAiSecuritySchema();
    await getD1().prepare("DELETE FROM runtime_events WHERE organization_id = ?").bind(actor.organizationId).run();
    return responseJson({ deleted: true });
  } catch {
    return responseJson({ error: "Le journal Runtime n’a pas pu être effacé." }, 500);
  }
}
