import { ensureAiSecuritySchema, getD1 } from "../db";
import {
  DEFAULT_RUNTIME_POLICIES,
  parseRuntimePolicies,
  type RuntimeEvaluation,
  type RuntimeEvaluationRequest,
  type RuntimePolicy,
} from "./runtime-policy.ts";

export async function readRuntimePolicies(organizationId: string): Promise<RuntimePolicy[]> {
  await ensureAiSecuritySchema();
  const rows = await getD1()
    .prepare(
      `SELECT policy_key, name, description, enabled, priority, mode, effect, conditions
       FROM runtime_policies
       WHERE organization_id = ?
       ORDER BY priority DESC, policy_key ASC
       LIMIT 100`,
    )
    .bind(organizationId)
    .all<{
      policy_key: string;
      name: string;
      description: string;
      enabled: number;
      priority: number;
      mode: RuntimePolicy["mode"];
      effect: RuntimePolicy["effect"];
      conditions: string;
    }>();
  if (!rows.results.length) return DEFAULT_RUNTIME_POLICIES.map((policy) => ({ ...policy, conditions: { ...policy.conditions } }));
  return parseRuntimePolicies(
    rows.results.map((row) => ({
      id: row.policy_key,
      name: row.name,
      description: row.description,
      enabled: Boolean(row.enabled),
      priority: row.priority,
      mode: row.mode,
      effect: row.effect,
      conditions: JSON.parse(row.conditions) as unknown,
    })),
  );
}

export async function replaceRuntimePolicies(organizationId: string, policies: RuntimePolicy[]) {
  await ensureAiSecuritySchema();
  const now = Date.now();
  await getD1().batch([
    getD1().prepare("DELETE FROM runtime_policies WHERE organization_id = ?").bind(organizationId),
    ...policies.map((policy) =>
        getD1()
          .prepare(
            `INSERT INTO runtime_policies
             (id, organization_id, policy_key, name, description, enabled, priority, mode, effect, conditions, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            crypto.randomUUID(),
            organizationId,
            policy.id,
            policy.name,
            policy.description,
            policy.enabled ? 1 : 0,
            policy.priority,
            policy.mode,
            policy.effect,
            JSON.stringify(policy.conditions),
            now,
            now,
          ),
      ),
  ]);
}

export async function appendRuntimeEvent(
  organizationId: string,
  actorHash: string,
  agentId: string | null,
  request: RuntimeEvaluationRequest,
  evaluation: RuntimeEvaluation,
) {
  await ensureAiSecuritySchema();
  const createdAt = Date.now();
  const id = crypto.randomUUID();
  await getD1().batch([
    getD1().prepare(
      `INSERT INTO runtime_events
       (id, organization_id, created_at, actor_hash, agent_id, server_name, tool_name,
        operation, data_class, destination_trust, risk, decision, enforced, policy_key,
        reason, correlation_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      id,
      organizationId,
      createdAt,
      actorHash,
      agentId,
      request.server,
      request.tool,
      request.operation,
      request.dataClass,
      request.destinationTrust,
      request.risk,
      evaluation.decision,
      evaluation.enforced ? 1 : 0,
      evaluation.matchedPolicyId,
      evaluation.reason,
      request.correlationId ?? null,
    ),
    getD1()
      .prepare(
        `DELETE FROM runtime_events
         WHERE organization_id = ? AND id IN (
           SELECT id FROM runtime_events
           WHERE organization_id = ?
           ORDER BY created_at DESC
           LIMIT -1 OFFSET 10000
         )`,
      )
      .bind(organizationId, organizationId),
  ]);
  return { id, createdAt: new Date(createdAt).toISOString() };
}

export async function readRuntimeEvents(organizationId: string, limit = 100) {
  await ensureAiSecuritySchema();
  const rows = await getD1()
    .prepare(
      `SELECT id, created_at, actor_hash, agent_id, server_name, tool_name, operation,
              data_class, destination_trust, risk, decision, enforced, policy_key,
              reason, correlation_id
       FROM runtime_events
       WHERE organization_id = ?
       ORDER BY created_at DESC
       LIMIT ?`,
    )
    .bind(organizationId, Math.max(1, Math.min(500, limit)))
    .all<{
      id: string;
      created_at: number;
      actor_hash: string;
      agent_id: string | null;
      server_name: string;
      tool_name: string;
      operation: string;
      data_class: string;
      destination_trust: string;
      risk: number;
      decision: string;
      enforced: number;
      policy_key: string | null;
      reason: string;
      correlation_id: string | null;
    }>();
  return rows.results.map((row) => ({
    id: row.id,
    createdAt: new Date(row.created_at).toISOString(),
    actorRef: row.actor_hash.slice(0, 12),
    agentId: row.agent_id,
    server: row.server_name,
    tool: row.tool_name,
    operation: row.operation,
    dataClass: row.data_class,
    destinationTrust: row.destination_trust,
    risk: row.risk,
    decision: row.decision,
    enforced: Boolean(row.enforced),
    policyId: row.policy_key,
    reason: row.reason,
    correlationId: row.correlation_id,
  }));
}
