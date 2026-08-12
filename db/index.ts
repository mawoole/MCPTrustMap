import { env } from "cloudflare:workers";
import { drizzle } from "drizzle-orm/d1";
import * as schema from "./schema";

export function getD1() {
  if (!env.DB) {
    throw new Error(
      "Cloudflare D1 binding `DB` is unavailable. Set the `d1` field in .openai/hosting.json to `DB` or let your control plane inject the real binding values before using the database."
    );
  }
  return env.DB;
}

export function getDb() {
  return drizzle(getD1(), { schema });
}

let auditHistorySchemaReady: Promise<void> | undefined;
let exceptionSyncSchemaReady: Promise<void> | undefined;
let aiSecuritySchemaReady: Promise<void> | undefined;

export function ensureAuditHistorySchema(): Promise<void> {
  auditHistorySchemaReady ??= getD1()
    .batch([
      getD1().prepare(`
        CREATE TABLE IF NOT EXISTS audit_history (
          id TEXT PRIMARY KEY NOT NULL,
          organization_id TEXT NOT NULL,
          actor_hash TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          source TEXT NOT NULL,
          score INTEGER NOT NULL,
          servers INTEGER NOT NULL,
          critical INTEGER NOT NULL,
          high INTEGER NOT NULL,
          medium INTEGER NOT NULL,
          to_fix INTEGER NOT NULL,
          secure INTEGER NOT NULL,
          rule_summary TEXT NOT NULL
        )
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS audit_history_organization_created_idx
        ON audit_history (organization_id, created_at)
      `),
    ])
    .then(() => undefined)
    .catch((error) => {
      auditHistorySchemaReady = undefined;
      throw error;
    });
  return auditHistorySchemaReady;
}

export function ensureExceptionSyncSchema(): Promise<void> {
  exceptionSyncSchemaReady ??= getD1()
    .batch([
      getD1().prepare(`
        CREATE TABLE IF NOT EXISTS exception_sync_records (
          record_key TEXT PRIMARY KEY NOT NULL,
          space_id TEXT NOT NULL,
          envelope TEXT NOT NULL,
          actor_hash TEXT NOT NULL,
          updated_at INTEGER NOT NULL,
          version INTEGER NOT NULL
        )
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS exception_sync_space_updated_idx
        ON exception_sync_records (space_id, updated_at)
      `),
      getD1().prepare(`
        CREATE TABLE IF NOT EXISTS exception_sync_events (
          id TEXT PRIMARY KEY NOT NULL,
          space_id TEXT NOT NULL,
          record_key TEXT NOT NULL,
          actor_hash TEXT NOT NULL,
          action TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          version INTEGER NOT NULL
        )
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS exception_sync_events_space_created_idx
        ON exception_sync_events (space_id, created_at)
      `),
    ])
    .then(() => undefined)
    .catch((error) => {
      exceptionSyncSchemaReady = undefined;
      throw error;
    });
  return exceptionSyncSchemaReady;
}

export function ensureAiSecuritySchema(): Promise<void> {
  aiSecuritySchemaReady ??= getD1()
    .batch([
      getD1().prepare(`
        CREATE TABLE IF NOT EXISTS trustmap_agents (
          id TEXT PRIMARY KEY NOT NULL,
          organization_id TEXT NOT NULL,
          name TEXT NOT NULL,
          platform TEXT NOT NULL,
          version TEXT NOT NULL,
          token_hash TEXT NOT NULL,
          token_prefix TEXT NOT NULL,
          created_by_hash TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          last_seen_at INTEGER,
          revoked_at INTEGER
        )
      `),
      getD1().prepare(`
        CREATE UNIQUE INDEX IF NOT EXISTS trustmap_agents_token_hash_uidx
        ON trustmap_agents (token_hash)
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS trustmap_agents_organization_created_idx
        ON trustmap_agents (organization_id, created_at)
      `),
      getD1().prepare(`
        CREATE TABLE IF NOT EXISTS ai_asset_nodes (
          id TEXT PRIMARY KEY NOT NULL,
          organization_id TEXT NOT NULL,
          external_key TEXT NOT NULL,
          type TEXT NOT NULL,
          name TEXT NOT NULL,
          status TEXT NOT NULL,
          risk INTEGER NOT NULL,
          metadata TEXT NOT NULL,
          source TEXT NOT NULL,
          agent_id TEXT,
          observed_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        )
      `),
      getD1().prepare(`
        CREATE UNIQUE INDEX IF NOT EXISTS ai_asset_nodes_organization_external_uidx
        ON ai_asset_nodes (organization_id, external_key)
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS ai_asset_nodes_organization_type_idx
        ON ai_asset_nodes (organization_id, type)
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS ai_asset_nodes_agent_idx
        ON ai_asset_nodes (agent_id)
      `),
      getD1().prepare(`
        CREATE TABLE IF NOT EXISTS ai_asset_edges (
          id TEXT PRIMARY KEY NOT NULL,
          organization_id TEXT NOT NULL,
          external_key TEXT NOT NULL,
          source_key TEXT NOT NULL,
          target_key TEXT NOT NULL,
          relation TEXT NOT NULL,
          source TEXT NOT NULL,
          agent_id TEXT,
          observed_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        )
      `),
      getD1().prepare(`
        CREATE UNIQUE INDEX IF NOT EXISTS ai_asset_edges_organization_external_uidx
        ON ai_asset_edges (organization_id, external_key)
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS ai_asset_edges_organization_relation_idx
        ON ai_asset_edges (organization_id, relation)
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS ai_asset_edges_agent_idx
        ON ai_asset_edges (agent_id)
      `),
      getD1().prepare(`
        CREATE TABLE IF NOT EXISTS runtime_policies (
          id TEXT PRIMARY KEY NOT NULL,
          organization_id TEXT NOT NULL,
          policy_key TEXT NOT NULL,
          name TEXT NOT NULL,
          description TEXT NOT NULL,
          enabled INTEGER NOT NULL,
          priority INTEGER NOT NULL,
          mode TEXT NOT NULL,
          effect TEXT NOT NULL,
          conditions TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        )
      `),
      getD1().prepare(`
        CREATE UNIQUE INDEX IF NOT EXISTS runtime_policies_organization_key_uidx
        ON runtime_policies (organization_id, policy_key)
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS runtime_policies_organization_priority_idx
        ON runtime_policies (organization_id, priority)
      `),
      getD1().prepare(`
        CREATE TABLE IF NOT EXISTS runtime_events (
          id TEXT PRIMARY KEY NOT NULL,
          organization_id TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          actor_hash TEXT NOT NULL,
          agent_id TEXT,
          server_name TEXT NOT NULL,
          tool_name TEXT NOT NULL,
          operation TEXT NOT NULL,
          data_class TEXT NOT NULL,
          destination_trust TEXT NOT NULL,
          risk INTEGER NOT NULL,
          decision TEXT NOT NULL,
          enforced INTEGER NOT NULL,
          policy_key TEXT,
          reason TEXT NOT NULL,
          correlation_id TEXT
        )
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS runtime_events_organization_created_idx
        ON runtime_events (organization_id, created_at)
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS runtime_events_organization_decision_idx
        ON runtime_events (organization_id, decision)
      `),
      getD1().prepare(`
        CREATE INDEX IF NOT EXISTS runtime_events_agent_idx
        ON runtime_events (agent_id)
      `),
      getD1().prepare("PRAGMA optimize"),
    ])
    .then(() => undefined)
    .catch((error) => {
      aiSecuritySchemaReady = undefined;
      throw error;
    });
  return aiSecuritySchemaReady;
}
