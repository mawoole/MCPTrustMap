import { ensureAiSecuritySchema, getD1 } from "../db";
import type { AiAssetEdge, AiAssetGraphSnapshot, AiAssetNode } from "./asset-graph.ts";

const BATCH_SIZE = 60;

type D1BatchStatements = Parameters<ReturnType<typeof getD1>["batch"]>[0];

async function runInBatches(statements: D1BatchStatements) {
  for (let offset = 0; offset < statements.length; offset += BATCH_SIZE) {
    await getD1().batch(statements.slice(offset, offset + BATCH_SIZE));
  }
}

export async function storeAssetGraph(
  organizationId: string,
  snapshot: AiAssetGraphSnapshot,
  agentId: string | null,
) {
  await ensureAiSecuritySchema();
  const observedAt = Date.parse(snapshot.generatedAt);
  const updatedAt = Date.now();
  await runInBatches(
    snapshot.nodes.map((node) =>
      getD1()
        .prepare(
          `INSERT INTO ai_asset_nodes
           (id, organization_id, external_key, type, name, status, risk, metadata, source, agent_id, observed_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (organization_id, external_key) DO UPDATE SET
             type = excluded.type,
             name = excluded.name,
             status = excluded.status,
             risk = excluded.risk,
             metadata = excluded.metadata,
             source = excluded.source,
             agent_id = excluded.agent_id,
             observed_at = excluded.observed_at,
             updated_at = excluded.updated_at`,
        )
        .bind(
          crypto.randomUUID(),
          organizationId,
          node.id,
          node.type,
          node.name,
          node.status,
          node.risk,
          JSON.stringify(node.metadata ?? {}),
          snapshot.source,
          agentId,
          observedAt,
          updatedAt,
        ),
    ),
  );
  await runInBatches(
    snapshot.edges.map((edge) =>
      getD1()
        .prepare(
          `INSERT INTO ai_asset_edges
           (id, organization_id, external_key, source_key, target_key, relation, source, agent_id, observed_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (organization_id, external_key) DO UPDATE SET
             source_key = excluded.source_key,
             target_key = excluded.target_key,
             relation = excluded.relation,
             source = excluded.source,
             agent_id = excluded.agent_id,
             observed_at = excluded.observed_at,
             updated_at = excluded.updated_at`,
        )
        .bind(
          crypto.randomUUID(),
          organizationId,
          edge.id,
          edge.source,
          edge.target,
          edge.relation,
          snapshot.source,
          agentId,
          observedAt,
          updatedAt,
        ),
    ),
  );
  if (agentId) {
    await getD1().batch([
      getD1().prepare("DELETE FROM ai_asset_edges WHERE organization_id = ? AND agent_id = ? AND updated_at < ?").bind(organizationId, agentId, updatedAt),
      getD1().prepare("DELETE FROM ai_asset_nodes WHERE organization_id = ? AND agent_id = ? AND updated_at < ?").bind(organizationId, agentId, updatedAt),
    ]);
  } else {
    await getD1().batch([
      getD1().prepare("DELETE FROM ai_asset_edges WHERE organization_id = ? AND source = 'browser' AND agent_id IS NULL AND updated_at < ?").bind(organizationId, updatedAt),
      getD1().prepare("DELETE FROM ai_asset_nodes WHERE organization_id = ? AND source = 'browser' AND agent_id IS NULL AND updated_at < ?").bind(organizationId, updatedAt),
    ]);
  }
  return { nodes: snapshot.nodes.length, edges: snapshot.edges.length, observedAt: snapshot.generatedAt };
}

export async function readAssetGraph(organizationId: string): Promise<{
  nodes: AiAssetNode[];
  edges: AiAssetEdge[];
  observedAt: string | null;
}> {
  await ensureAiSecuritySchema();
  const [nodeRows, edgeRows] = await Promise.all([
    getD1()
      .prepare(
        `SELECT external_key, type, name, status, risk, metadata, observed_at
         FROM ai_asset_nodes
         WHERE organization_id = ?
         ORDER BY risk DESC, name ASC
         LIMIT 2000`,
      )
      .bind(organizationId)
      .all<{
        external_key: string;
        type: AiAssetNode["type"];
        name: string;
        status: AiAssetNode["status"];
        risk: number;
        metadata: string;
        observed_at: number;
      }>(),
    getD1()
      .prepare(
        `SELECT external_key, source_key, target_key, relation, observed_at
         FROM ai_asset_edges
         WHERE organization_id = ?
         ORDER BY updated_at DESC
         LIMIT 5000`,
      )
      .bind(organizationId)
      .all<{
        external_key: string;
        source_key: string;
        target_key: string;
        relation: AiAssetEdge["relation"];
        observed_at: number;
      }>(),
  ]);
  const observed = [
    ...nodeRows.results.map((row) => row.observed_at),
    ...edgeRows.results.map((row) => row.observed_at),
  ];
  return {
    nodes: nodeRows.results.map((row) => {
      let metadata: AiAssetNode["metadata"];
      try {
        metadata = JSON.parse(row.metadata) as AiAssetNode["metadata"];
      } catch {
        metadata = undefined;
      }
      return {
        id: row.external_key,
        type: row.type,
        name: row.name,
        status: row.status,
        risk: row.risk,
        ...(metadata && Object.keys(metadata).length ? { metadata } : {}),
      };
    }),
    edges: edgeRows.results.map((row) => ({
      id: row.external_key,
      source: row.source_key,
      target: row.target_key,
      relation: row.relation,
    })),
    observedAt: observed.length ? new Date(Math.max(...observed)).toISOString() : null,
  };
}

export async function upsertRuntimeAsset(
  organizationId: string,
  type: "mcp-server" | "tool",
  externalKey: string,
  name: string,
  risk: number,
  agentId: string | null,
) {
  await ensureAiSecuritySchema();
  const now = Date.now();
  await getD1()
    .prepare(
      `INSERT INTO ai_asset_nodes
       (id, organization_id, external_key, type, name, status, risk, metadata, source, agent_id, observed_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, '{}', 'runtime', ?, ?, ?)
       ON CONFLICT (organization_id, external_key) DO UPDATE SET
         name = excluded.name,
         status = excluded.status,
         risk = excluded.risk,
         source = 'runtime',
         agent_id = COALESCE(excluded.agent_id, ai_asset_nodes.agent_id),
         observed_at = excluded.observed_at,
         updated_at = excluded.updated_at`,
    )
    .bind(
      crypto.randomUUID(),
      organizationId,
      externalKey,
      type,
      name,
      risk >= 85 ? "critical" : risk >= 50 ? "attention" : "trusted",
      risk,
      agentId,
      now,
      now,
    )
    .run();
}

export async function upsertRuntimeEdge(
  organizationId: string,
  externalKey: string,
  sourceKey: string,
  targetKey: string,
  agentId: string | null,
) {
  await ensureAiSecuritySchema();
  const now = Date.now();
  await getD1()
    .prepare(
      `INSERT INTO ai_asset_edges
       (id, organization_id, external_key, source_key, target_key, relation, source, agent_id, observed_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'exposes', 'runtime', ?, ?, ?)
       ON CONFLICT (organization_id, external_key) DO UPDATE SET
         source_key = excluded.source_key,
         target_key = excluded.target_key,
         source = 'runtime',
         agent_id = COALESCE(excluded.agent_id, ai_asset_edges.agent_id),
         observed_at = excluded.observed_at,
         updated_at = excluded.updated_at`,
    )
    .bind(
      crypto.randomUUID(),
      organizationId,
      externalKey,
      sourceKey,
      targetKey,
      agentId,
      now,
      now,
    )
    .run();
}
