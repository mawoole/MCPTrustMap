import { ensureAiSecuritySchema, getD1 } from "../../../db";
import { authenticateAgent } from "../../../lib/agent-auth";
import { parseAssetGraphSnapshot } from "../../../lib/asset-graph";
import { storeAssetGraph } from "../../../lib/asset-graph-store";

export const dynamic = "force-dynamic";
const MAX_REQUEST_BYTES = 2_000_000;

function responseJson(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

export async function POST(request: Request) {
  try {
    const agent = await authenticateAgent(request);
    if (!agent) return responseJson({ error: "Jeton d’agent invalide ou révoqué." }, 401);
    const contentType = request.headers.get("Content-Type") ?? "";
    if (!contentType.toLowerCase().startsWith("application/json")) return responseJson({ error: "Content-Type JSON obligatoire." }, 415);
    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > MAX_REQUEST_BYTES) return responseJson({ error: "Le graphe dépasse la limite autorisée." }, 413);
    const snapshot = parseAssetGraphSnapshot(JSON.parse(raw) as unknown);
    snapshot.source = "trustmap-agent";
    const stored = await storeAssetGraph(agent.organizationId, snapshot, agent.id);
    const reportedPlatform = snapshot.agent?.platform || agent.platform;
    const reportedVersion = snapshot.agent?.version || agent.version;
    await ensureAiSecuritySchema();
    await getD1()
      .prepare(
        `UPDATE trustmap_agents
         SET last_seen_at = ?, platform = ?, version = ?
         WHERE id = ? AND organization_id = ? AND revoked_at IS NULL`,
      )
      .bind(Date.now(), reportedPlatform, reportedVersion, agent.id, agent.organizationId)
      .run();
    return responseJson({ accepted: true, stored });
  } catch (error) {
    const invalid = error instanceof SyntaxError || (error instanceof Error && /graph|node|edge/.test(error.message));
    return responseJson(
      { error: invalid ? "L’inventaire assaini est invalide." : "L’inventaire n’a pas pu être reçu." },
      invalid ? 400 : 500,
    );
  }
}
