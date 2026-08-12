import type {
  RuntimeDataClass,
  RuntimeDecision,
  RuntimeEvaluation,
  RuntimeEvaluationRequest,
  RuntimeOperation,
} from "./runtime-policy.ts";

export const MAX_GATEWAY_MESSAGE_BYTES = 1_048_576;

export type RuntimeGatewayOptions = {
  endpoint: string;
  token: string;
  server: string;
  agentName: string;
  dataClass: RuntimeDataClass;
  destinationTrust: RuntimeEvaluationRequest["destinationTrust"];
  containsSensitiveInput: boolean;
  risk?: number;
  failOpen: boolean;
  allowReview: boolean;
  timeoutMs: number;
};

export type RuntimeGatewayResult = {
  action: "forward" | "block" | "ignore";
  response?: Record<string, unknown>;
  evaluation?: RuntimeEvaluation;
  correlationId?: string;
  reason?: string;
};

type JsonRpcRequest = {
  jsonrpc?: unknown;
  id?: unknown;
  method?: unknown;
  params?: unknown;
};

type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

const operationPatterns: Array<[RuntimeOperation, RegExp]> = [
  ["admin", /(?:^|[_-])(admin|permission|grant|revoke|credential|config|setting)(?:$|[_-])/i],
  ["execute", /(?:^|[_-])(execute|exec|run|shell|command|deploy|install|start|stop|restart)(?:$|[_-])/i],
  ["write", /(?:^|[_-])(write|create|update|delete|remove|move|copy|rename|patch|edit|upload|send|post|put)(?:$|[_-])/i],
  ["read", /(?:^|[_-])(read|get|list|search|find|fetch|query|download|view|inspect|scan|audit)(?:$|[_-])/i],
];

const operationRisk: Record<RuntimeOperation, number> = {
  read: 25,
  write: 60,
  execute: 85,
  admin: 90,
  unknown: 55,
};

function compact(value: string, maxLength: number): string {
  return value.trim().replace(/\s+/g, " ").slice(0, maxLength);
}

function isJsonRpcId(value: unknown): value is string | number | null {
  return value === null || typeof value === "string" || (typeof value === "number" && Number.isFinite(value));
}

function gatewayError(
  request: JsonRpcRequest,
  code: number,
  message: string,
  data: Record<string, unknown>,
): Record<string, unknown> | undefined {
  if (!("id" in request) || !isJsonRpcId(request.id)) return undefined;
  return {
    jsonrpc: "2.0",
    id: request.id,
    error: { code, message, data },
  };
}

function unavailableResult(
  request: JsonRpcRequest,
  correlationId: string,
  options: RuntimeGatewayOptions,
  reason: string,
  mayFailOpen: boolean,
): RuntimeGatewayResult {
  if (options.failOpen && mayFailOpen) {
    return { action: "forward", correlationId, reason };
  }
  return {
    action: "block",
    correlationId,
    reason,
    response: gatewayError(request, -32003, "Décision MCP TrustMap indisponible.", {
      decision: "deny",
      correlationId,
      reason,
    }),
  };
}

export function inferRuntimeOperation(tool: string): RuntimeOperation {
  const normalized = compact(tool, 160);
  return operationPatterns.find(([, pattern]) => pattern.test(normalized))?.[0] ?? "unknown";
}

export function inferRuntimeRisk(operation: RuntimeOperation): number {
  return operationRisk[operation];
}

export function sanitizeGatewayEnvironment(environment: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const sanitized = { ...environment };
  delete sanitized.TRUSTMAP_AGENT_TOKEN;
  return sanitized;
}

export async function authorizeRuntimeGatewayMessage(
  line: string,
  options: RuntimeGatewayOptions,
  fetchImpl: FetchLike = fetch,
): Promise<RuntimeGatewayResult> {
  if (!line.trim()) return { action: "ignore" };
  if (new TextEncoder().encode(line).byteLength > MAX_GATEWAY_MESSAGE_BYTES) {
    return {
      action: "block",
      reason: "Message JSON-RPC supérieur à la limite de 1 Mio.",
      response: {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32004, message: "Message MCP trop volumineux." },
      },
    };
  }

  let request: JsonRpcRequest;
  try {
    request = JSON.parse(line) as JsonRpcRequest;
  } catch {
    return { action: "forward" };
  }
  if (!request || typeof request !== "object" || request.method !== "tools/call") {
    return { action: "forward" };
  }
  const params = request.params;
  if (!params || typeof params !== "object" || Array.isArray(params)) return { action: "forward" };
  const toolValue = (params as Record<string, unknown>).name;
  if (typeof toolValue !== "string" || !toolValue.trim()) return { action: "forward" };

  const tool = compact(toolValue, 160);
  const operation = inferRuntimeOperation(tool);
  const correlationId = crypto.randomUUID();
  const payload: RuntimeEvaluationRequest = {
    agentName: compact(options.agentName, 120),
    server: compact(options.server, 160),
    tool,
    operation,
    dataClass: options.dataClass,
    destinationTrust: options.destinationTrust,
    risk: options.risk ?? inferRuntimeRisk(operation),
    containsSensitiveInput: options.containsSensitiveInput,
    correlationId,
  };

  let response: Response;
  try {
    response = await fetchImpl(new URL("/api/runtime/evaluate", options.endpoint), {
      method: "POST",
      headers: {
        Authorization: `Bearer ${options.token}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(options.timeoutMs),
    });
  } catch {
    return unavailableResult(request, correlationId, options, "Le point de décision ne répond pas.", true);
  }

  let body: { evaluation?: RuntimeEvaluation; error?: string } = {};
  try {
    body = await response.json() as typeof body;
  } catch {
    return unavailableResult(
      request,
      correlationId,
      options,
      "Le point de décision a renvoyé une réponse invalide.",
      response.status >= 500,
    );
  }
  const evaluation = body.evaluation;
  const decisions = new Set<RuntimeDecision>(["allow", "review", "deny", "observe"]);
  if (!evaluation || !decisions.has(evaluation.decision)) {
    return unavailableResult(
      request,
      correlationId,
      options,
      body.error || `Décision refusée (${response.status}).`,
      response.status >= 500,
    );
  }

  const blocked = evaluation.decision === "deny" || (evaluation.decision === "review" && !options.allowReview);
  if (!blocked) return { action: "forward", evaluation, correlationId };
  const review = evaluation.decision === "review";
  return {
    action: "block",
    evaluation,
    correlationId,
    reason: evaluation.reason,
    response: gatewayError(
      request,
      review ? -32002 : -32001,
      review ? "Validation humaine requise par MCP TrustMap." : "Appel bloqué par MCP TrustMap.",
      {
        decision: evaluation.decision,
        correlationId,
        matchedPolicyId: evaluation.matchedPolicyId,
        reason: evaluation.reason,
      },
    ),
  };
}
