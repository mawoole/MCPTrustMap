import { getAuthContext } from "../../../lib/auth/server";
import {
  parseAssetGraphSnapshot,
  summarizeAssetGraph,
} from "../../../lib/asset-graph";
import { readAssetGraph, storeAssetGraph } from "../../../lib/asset-graph-store";

export const dynamic = "force-dynamic";
const MAX_REQUEST_BYTES = 2_000_000;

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
    const graph = await readAssetGraph(actor.organizationId);
    return responseJson({
      ...graph,
      summary: summarizeAssetGraph(graph.nodes, graph.edges),
    });
  } catch {
    return responseJson({ error: "Le graphe d’actifs n’a pas pu être chargé." }, 500);
  }
}

export async function POST(request: Request) {
  try {
    if (!sameOrigin(request)) return responseJson({ error: "Origine de requête refusée." }, 403);
    const actor = await getAuthContext(request.headers);
    if (!actor) return responseJson({ error: "Authentification requise." }, 401);
    if (actor.role === "reader") return responseJson({ error: "Le rôle Reader ne peut pas synchroniser le graphe." }, 403);
    const raw = await request.text();
    if (new TextEncoder().encode(raw).byteLength > MAX_REQUEST_BYTES) return responseJson({ error: "Le graphe dépasse la limite autorisée." }, 413);
    const snapshot = parseAssetGraphSnapshot(JSON.parse(raw) as unknown);
    snapshot.source = "browser";
    const stored = await storeAssetGraph(actor.organizationId, snapshot, null);
    return responseJson({ stored }, 201);
  } catch (error) {
    const invalid = error instanceof SyntaxError || (error instanceof Error && error.message.startsWith("invalid"));
    return responseJson(
      { error: invalid ? "Le graphe d’actifs est invalide." : "Le graphe n’a pas pu être synchronisé." },
      invalid ? 400 : 500,
    );
  }
}
