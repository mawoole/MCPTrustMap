import { ensureAiSecuritySchema, getD1 } from "../../../db";
import { createAgentToken, hashAgentToken } from "../../../lib/agent-auth";
import { getAuthContext } from "../../../lib/auth/server";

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

function clean(value: unknown, maxLength: number): string {
  return typeof value === "string" ? value.trim().replace(/\s+/g, " ").slice(0, maxLength) : "";
}

export async function GET(request: Request) {
  try {
    const actor = await getAuthContext(request.headers);
    if (!actor) return responseJson({ error: "Authentification requise." }, 401);
    await ensureAiSecuritySchema();
    const result = await getD1()
      .prepare(
        `SELECT id, name, platform, version, token_prefix, created_at, last_seen_at, revoked_at
         FROM trustmap_agents
         WHERE organization_id = ?
         ORDER BY created_at DESC
         LIMIT 100`,
      )
      .bind(actor.organizationId)
      .all<{
        id: string;
        name: string;
        platform: string;
        version: string;
        token_prefix: string;
        created_at: number;
        last_seen_at: number | null;
        revoked_at: number | null;
      }>();
    return responseJson({
      agents: result.results.map((row) => ({
        id: row.id,
        name: row.name,
        platform: row.platform,
        version: row.version,
        tokenPrefix: row.token_prefix,
        createdAt: new Date(row.created_at).toISOString(),
        lastSeenAt: row.last_seen_at ? new Date(row.last_seen_at).toISOString() : null,
        revokedAt: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
      })),
    });
  } catch {
    return responseJson({ error: "Les agents n’ont pas pu être chargés." }, 500);
  }
}

export async function POST(request: Request) {
  try {
    if (!sameOrigin(request)) return responseJson({ error: "Origine de requête refusée." }, 403);
    const actor = await getAuthContext(request.headers);
    if (!actor) return responseJson({ error: "Authentification requise." }, 401);
    if (actor.role !== "admin") return responseJson({ error: "Seul un administrateur peut enrôler un agent." }, 403);
    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > 8_192) return responseJson({ error: "Requête trop volumineuse." }, 413);
    const value = JSON.parse(raw) as Record<string, unknown>;
    const name = clean(value.name, 100);
    const platform = clean(value.platform, 40) || "unknown";
    const version = clean(value.version, 32) || "1.0.0";
    if (!name) return responseJson({ error: "Le nom de l’agent est obligatoire." }, 400);

    await ensureAiSecuritySchema();
    const id = crypto.randomUUID();
    const token = createAgentToken();
    const tokenHash = await hashAgentToken(token);
    const createdAt = Date.now();
    await getD1()
      .prepare(
        `INSERT INTO trustmap_agents
         (id, organization_id, name, platform, version, token_hash, token_prefix, created_by_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        actor.organizationId,
        name,
        platform,
        version,
        tokenHash,
        `${token.slice(0, 16)}…`,
        actor.actorHash,
        createdAt,
      )
      .run();
    return responseJson(
      {
        agent: { id, name, platform, version, createdAt: new Date(createdAt).toISOString() },
        token,
        warning: "Ce jeton ne sera plus affiché. Stockez-le dans TRUSTMAP_AGENT_TOKEN.",
      },
      201,
    );
  } catch (error) {
    return responseJson(
      { error: error instanceof SyntaxError ? "La requête est invalide." : "L’agent n’a pas pu être enrôlé." },
      error instanceof SyntaxError ? 400 : 500,
    );
  }
}

export async function DELETE(request: Request) {
  try {
    if (!sameOrigin(request)) return responseJson({ error: "Origine de requête refusée." }, 403);
    const actor = await getAuthContext(request.headers);
    if (!actor) return responseJson({ error: "Authentification requise." }, 401);
    if (actor.role !== "admin") return responseJson({ error: "Seul un administrateur peut révoquer un agent." }, 403);
    const id = new URL(request.url).searchParams.get("id")?.trim() ?? "";
    if (!/^[0-9a-f-]{36}$/i.test(id)) return responseJson({ error: "Identifiant d’agent invalide." }, 400);
    await ensureAiSecuritySchema();
    const result = await getD1()
      .prepare(
        `UPDATE trustmap_agents SET revoked_at = ?
         WHERE id = ? AND organization_id = ? AND revoked_at IS NULL`,
      )
      .bind(Date.now(), id, actor.organizationId)
      .run();
    return responseJson({ revoked: (result.meta.changes ?? 0) === 1 });
  } catch {
    return responseJson({ error: "L’agent n’a pas pu être révoqué." }, 500);
  }
}
