export type RuntimeMode = "observe" | "enforce";
export type RuntimeDecision = "allow" | "review" | "deny" | "observe";
export type RuntimeOperation = "read" | "write" | "execute" | "admin" | "unknown";
export type RuntimeDataClass = "public" | "internal" | "confidential" | "restricted";

export type RuntimePolicy = {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  mode: RuntimeMode;
  effect: Exclude<RuntimeDecision, "observe">;
  conditions: {
    agent?: string;
    server?: string;
    tool?: string;
    operations?: RuntimeOperation[];
    dataClasses?: RuntimeDataClass[];
    destinationTrust?: Array<"trusted" | "external" | "unknown">;
    minimumRisk?: number;
    requiresSensitiveInput?: boolean;
  };
};

export type RuntimeEvaluationRequest = {
  agentId?: string;
  agentName?: string;
  server: string;
  tool: string;
  operation: RuntimeOperation;
  dataClass: RuntimeDataClass;
  destinationTrust: "trusted" | "external" | "unknown";
  risk: number;
  containsSensitiveInput: boolean;
  correlationId?: string;
};

export type RuntimeEvaluation = {
  decision: RuntimeDecision;
  enforced: boolean;
  matchedPolicyId: string | null;
  matchedPolicyName: string | null;
  reason: string;
  wouldDecision?: Exclude<RuntimeDecision, "observe">;
};

export const DEFAULT_RUNTIME_POLICIES: RuntimePolicy[] = [
  {
    id: "TM-RUN-001",
    name: "Bloquer l’exfiltration de données restreintes",
    description: "Refuse l’envoi de données restreintes ou de secrets vers une destination externe ou inconnue.",
    enabled: true,
    priority: 100,
    mode: "enforce",
    effect: "deny",
    conditions: {
      dataClasses: ["restricted"],
      destinationTrust: ["external", "unknown"],
    },
  },
  {
    id: "TM-RUN-002",
    name: "Bloquer les appels à risque critique",
    description: "Refuse toute invocation dont le risque calculé atteint 85/100.",
    enabled: true,
    priority: 90,
    mode: "enforce",
    effect: "deny",
    conditions: { minimumRisk: 85 },
  },
  {
    id: "TM-RUN-003",
    name: "Validation humaine des actions sensibles",
    description: "Exige une validation humaine avant les écritures, exécutions et opérations administratives.",
    enabled: true,
    priority: 70,
    mode: "enforce",
    effect: "review",
    conditions: { operations: ["write", "execute", "admin"] },
  },
  {
    id: "TM-RUN-004",
    name: "Observer les secrets dans les appels d’outils",
    description: "Signale les appels contenant une entrée sensible, sans les bloquer pendant la phase d’apprentissage.",
    enabled: true,
    priority: 50,
    mode: "observe",
    effect: "deny",
    conditions: { requiresSensitiveInput: true },
  },
];

const operations = new Set<RuntimeOperation>(["read", "write", "execute", "admin", "unknown"]);
const dataClasses = new Set<RuntimeDataClass>(["public", "internal", "confidential", "restricted"]);

function compact(value: string, maxLength: number): string {
  return value.trim().replace(/\s+/g, " ").slice(0, maxLength);
}

function wildcardMatches(pattern: string | undefined, value: string): boolean {
  if (!pattern || pattern === "*") return true;
  const escaped = pattern
    .slice(0, 120)
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replaceAll("*", ".*");
  return new RegExp(`^${escaped}$`, "i").test(value);
}

export function runtimePolicyMatches(policy: RuntimePolicy, request: RuntimeEvaluationRequest): boolean {
  const conditions = policy.conditions;
  if (!wildcardMatches(conditions.agent, request.agentName || request.agentId || "")) return false;
  if (!wildcardMatches(conditions.server, request.server)) return false;
  if (!wildcardMatches(conditions.tool, request.tool)) return false;
  if (conditions.operations?.length && !conditions.operations.includes(request.operation)) return false;
  if (conditions.dataClasses?.length && !conditions.dataClasses.includes(request.dataClass)) return false;
  if (conditions.destinationTrust?.length && !conditions.destinationTrust.includes(request.destinationTrust)) return false;
  if (conditions.minimumRisk !== undefined && request.risk < conditions.minimumRisk) return false;
  if (conditions.requiresSensitiveInput !== undefined && request.containsSensitiveInput !== conditions.requiresSensitiveInput) return false;
  return true;
}

export function evaluateRuntimeRequest(
  policies: RuntimePolicy[],
  request: RuntimeEvaluationRequest,
): RuntimeEvaluation {
  const policy = [...policies]
    .filter((candidate) => candidate.enabled)
    .sort((left, right) => right.priority - left.priority)
    .find((candidate) => runtimePolicyMatches(candidate, request));
  if (!policy) {
    return {
      decision: "allow",
      enforced: true,
      matchedPolicyId: null,
      matchedPolicyName: null,
      reason: "Aucune politique restrictive ne correspond à cet appel.",
    };
  }
  if (policy.mode === "observe") {
    return {
      decision: "observe",
      enforced: false,
      wouldDecision: policy.effect,
      matchedPolicyId: policy.id,
      matchedPolicyName: policy.name,
      reason: `Politique ${policy.id} observée : ${policy.description}`,
    };
  }
  return {
    decision: policy.effect,
    enforced: true,
    matchedPolicyId: policy.id,
    matchedPolicyName: policy.name,
    reason: `Politique ${policy.id} appliquée : ${policy.description}`,
  };
}

export function parseRuntimeEvaluationRequest(value: unknown): RuntimeEvaluationRequest {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("invalid-runtime-request");
  const item = value as Record<string, unknown>;
  if (
    typeof item.server !== "string" || !item.server.trim() || item.server.length > 160 ||
    typeof item.tool !== "string" || !item.tool.trim() || item.tool.length > 160 ||
    typeof item.operation !== "string" || !operations.has(item.operation as RuntimeOperation) ||
    typeof item.dataClass !== "string" || !dataClasses.has(item.dataClass as RuntimeDataClass) ||
    !["trusted", "external", "unknown"].includes(String(item.destinationTrust)) ||
    typeof item.risk !== "number" || !Number.isInteger(item.risk) || item.risk < 0 || item.risk > 100 ||
    typeof item.containsSensitiveInput !== "boolean"
  ) throw new Error("invalid-runtime-request");
  return {
    ...(typeof item.agentId === "string" ? { agentId: compact(item.agentId, 120) } : {}),
    ...(typeof item.agentName === "string" ? { agentName: compact(item.agentName, 120) } : {}),
    server: compact(item.server, 160),
    tool: compact(item.tool, 160),
    operation: item.operation as RuntimeOperation,
    dataClass: item.dataClass as RuntimeDataClass,
    destinationTrust: item.destinationTrust as RuntimeEvaluationRequest["destinationTrust"],
    risk: item.risk,
    containsSensitiveInput: item.containsSensitiveInput,
    ...(typeof item.correlationId === "string" ? { correlationId: compact(item.correlationId, 120) } : {}),
  };
}

export function parseRuntimePolicies(value: unknown): RuntimePolicy[] {
  if (!Array.isArray(value) || value.length > 50) throw new Error("invalid-policies");
  const ids = new Set<string>();
  return value.map((candidate) => {
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) throw new Error("invalid-policy");
    const item = candidate as Record<string, unknown>;
    const conditions = item.conditions;
    if (
      typeof item.id !== "string" || !/^[A-Z0-9][A-Z0-9._-]{2,63}$/.test(item.id) || ids.has(item.id) ||
      typeof item.name !== "string" || !item.name.trim() || item.name.length > 120 ||
      typeof item.description !== "string" || !item.description.trim() || item.description.length > 500 ||
      typeof item.enabled !== "boolean" ||
      typeof item.priority !== "number" || !Number.isInteger(item.priority) || item.priority < 0 || item.priority > 1_000 ||
      !["observe", "enforce"].includes(String(item.mode)) ||
      !["allow", "review", "deny"].includes(String(item.effect)) ||
      !conditions || typeof conditions !== "object" || Array.isArray(conditions)
    ) throw new Error("invalid-policy");
    ids.add(item.id);
    const raw = conditions as Record<string, unknown>;
    const parsedConditions: RuntimePolicy["conditions"] = {};
    if (typeof raw.agent === "string") parsedConditions.agent = compact(raw.agent, 120);
    if (typeof raw.server === "string") parsedConditions.server = compact(raw.server, 120);
    if (typeof raw.tool === "string") parsedConditions.tool = compact(raw.tool, 120);
    if (Array.isArray(raw.operations) && raw.operations.every((value) => typeof value === "string" && operations.has(value as RuntimeOperation))) parsedConditions.operations = raw.operations as RuntimeOperation[];
    if (Array.isArray(raw.dataClasses) && raw.dataClasses.every((value) => typeof value === "string" && dataClasses.has(value as RuntimeDataClass))) parsedConditions.dataClasses = raw.dataClasses as RuntimeDataClass[];
    if (Array.isArray(raw.destinationTrust) && raw.destinationTrust.every((value) => ["trusted", "external", "unknown"].includes(String(value)))) parsedConditions.destinationTrust = raw.destinationTrust as RuntimePolicy["conditions"]["destinationTrust"];
    if (typeof raw.minimumRisk === "number" && Number.isInteger(raw.minimumRisk) && raw.minimumRisk >= 0 && raw.minimumRisk <= 100) parsedConditions.minimumRisk = raw.minimumRisk;
    if (typeof raw.requiresSensitiveInput === "boolean") parsedConditions.requiresSensitiveInput = raw.requiresSensitiveInput;
    return {
      id: item.id,
      name: compact(item.name, 120),
      description: compact(item.description, 500),
      enabled: item.enabled,
      priority: item.priority,
      mode: item.mode as RuntimeMode,
      effect: item.effect as RuntimePolicy["effect"],
      conditions: parsedConditions,
    };
  });
}
