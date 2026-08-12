import { authenticateAgent } from "../../../../lib/agent-auth";
import {
  createAssetEdgeExternalId,
  createAssetExternalId,
} from "../../../../lib/asset-graph";
import { upsertRuntimeAsset, upsertRuntimeEdge } from "../../../../lib/asset-graph-store";
import { getAuthContext } from "../../../../lib/auth/server";
import {
  evaluateRuntimeRequest,
  parseRuntimeEvaluationRequest,
} from "../../../../lib/runtime-policy";
import {
  appendRuntimeEvent,
  readRuntimePolicies,
} from "../../../../lib/runtime-store";

export const dynamic = "force-dynamic";
const MAX_REQUEST_BYTES = 32_768;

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

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function POST(request: Request) {
  try {
    const actor = await getAuthContext(request.headers);
    const agent = actor ? null : await authenticateAgent(request);
    if (!actor && !agent) return responseJson({ error: "Session ou jeton d’agent requis." }, 401);
    if (actor && !sameOrigin(request)) return responseJson({ error: "Origine de requête refusée." }, 403);
    if (actor?.role === "reader") return responseJson({ error: "Le rôle Reader ne peut pas créer de décision Runtime." }, 403);
    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > MAX_REQUEST_BYTES) return responseJson({ error: "La décision Runtime dépasse la limite autorisée." }, 413);
    const input = parseRuntimeEvaluationRequest(JSON.parse(raw) as unknown);
    const organizationId = actor?.organizationId ?? agent!.organizationId;
    const agentId = agent?.id ?? input.agentId ?? null;
    const policies = await readRuntimePolicies(organizationId);
    const evaluation = evaluateRuntimeRequest(policies, {
      ...input,
      ...(agent ? { agentId: agent.id, agentName: agent.name } : {}),
    });
    const actorHash = actor?.actorHash ?? await sha256(`mcp-trustmap:agent:${agent!.id}`);
    const event = await appendRuntimeEvent(organizationId, actorHash, agentId, input, evaluation);

    const serverKey = createAssetExternalId("mcp-server", input.server);
    const toolKey = createAssetExternalId("tool", `${input.server}:${input.tool}`);
    await Promise.all([
      upsertRuntimeAsset(organizationId, "mcp-server", serverKey, input.server, input.risk, agentId),
      upsertRuntimeAsset(organizationId, "tool", toolKey, input.tool, input.risk, agentId),
      upsertRuntimeEdge(
        organizationId,
        createAssetEdgeExternalId(serverKey, "exposes", toolKey),
        serverKey,
        toolKey,
        agentId,
      ),
    ]);

    return responseJson({ evaluation, event }, evaluation.decision === "deny" ? 403 : 200);
  } catch (error) {
    const invalid = error instanceof SyntaxError || (error instanceof Error && error.message === "invalid-runtime-request");
    return responseJson(
      { error: invalid ? "La demande de décision Runtime est invalide." : "La décision Runtime n’a pas pu être calculée." },
      invalid ? 400 : 500,
    );
  }
}
