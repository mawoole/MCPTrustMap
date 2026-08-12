import type { McpServer } from "./audit-engine.ts";

export const ASSET_GRAPH_SCHEMA_VERSION = "1.0" as const;
export const MAX_ASSET_NODES = 2_000;
export const MAX_ASSET_EDGES = 5_000;

export type AiAssetType =
  | "agent"
  | "client"
  | "mcp-server"
  | "tool"
  | "model"
  | "data-source"
  | "component"
  | "identity"
  | "transport"
  | "control";

export type AiAssetStatus = "trusted" | "attention" | "critical" | "unknown";

export type AiAssetNode = {
  id: string;
  type: AiAssetType;
  name: string;
  status: AiAssetStatus;
  risk: number;
  metadata?: Record<string, string | number | boolean>;
};

export type AiAssetEdge = {
  id: string;
  source: string;
  target: string;
  relation:
    | "hosts"
    | "configures"
    | "exposes"
    | "uses"
    | "connects"
    | "owns"
    | "depends-on"
    | "violates"
    | "observed-by";
};

export type AiAssetGraphSnapshot = {
  schemaVersion: typeof ASSET_GRAPH_SCHEMA_VERSION;
  generatedAt: string;
  source: "browser" | "trustmap-agent" | "runtime";
  agent?: {
    name: string;
    platform: string;
    version: string;
  };
  nodes: AiAssetNode[];
  edges: AiAssetEdge[];
};

export type AiAssetGraphSummary = {
  assets: number;
  critical: number;
  relationships: number;
  coverage: number;
  byType: Record<AiAssetType, number>;
};

const assetTypes = new Set<AiAssetType>([
  "agent",
  "client",
  "mcp-server",
  "tool",
  "model",
  "data-source",
  "component",
  "identity",
  "transport",
  "control",
]);

const statuses = new Set<AiAssetStatus>([
  "trusted",
  "attention",
  "critical",
  "unknown",
]);

function compact(value: string, maxLength = 160): string {
  return value.trim().replace(/\s+/g, " ").slice(0, maxLength);
}

function stableHash(value: string): string {
  let hash = 2_166_136_261;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 16_777_619);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

export function createAssetExternalId(type: AiAssetType, key: string): string {
  return `${type}:${stableHash(`${type}\0${key.toLowerCase()}`)}`;
}

export function createAssetEdgeExternalId(source: string, relation: AiAssetEdge["relation"], target: string) {
  return `edge:${stableHash(`${source}\0${relation}\0${target}`)}`;
}

function mapServerStatus(server: McpServer): AiAssetStatus {
  if (server.status === "secure") return "trusted";
  if (server.status === "critical") return "critical";
  return "attention";
}

function addEdge(
  edges: Map<string, AiAssetEdge>,
  source: string,
  relation: AiAssetEdge["relation"],
  target: string,
) {
  const id = createAssetEdgeExternalId(source, relation, target);
  edges.set(id, { id, source, relation, target });
}

export function createAssetGraphFromServers(
  servers: McpServer[],
  options: {
    source?: AiAssetGraphSnapshot["source"];
    generatedAt?: Date;
    agent?: AiAssetGraphSnapshot["agent"];
  } = {},
): AiAssetGraphSnapshot {
  const nodes = new Map<string, AiAssetNode>();
  const edges = new Map<string, AiAssetEdge>();

  let agentNodeId: string | undefined;
  if (options.agent) {
    agentNodeId = createAssetExternalId("agent", options.agent.name);
    nodes.set(agentNodeId, {
      id: agentNodeId,
      type: "agent",
      name: compact(options.agent.name, 100),
      status: "trusted",
      risk: 0,
      metadata: {
        platform: compact(options.agent.platform, 40),
        version: compact(options.agent.version, 32),
      },
    });
  }

  for (const server of servers.slice(0, 500)) {
    const serverNodeId = createAssetExternalId("mcp-server", server.id || server.name);
    nodes.set(serverNodeId, {
      id: serverNodeId,
      type: "mcp-server",
      name: compact(server.name, 120),
      status: mapServerStatus(server),
      risk: Math.max(0, Math.min(100, 100 - server.score)),
      metadata: {
        score: server.score,
        findings: server.findings.length,
        source: compact(server.source, 80),
        transport: compact(server.transport, 40),
      },
    });
    if (agentNodeId) addEdge(edges, serverNodeId, "observed-by", agentNodeId);

    const clientNodeId = createAssetExternalId("client", server.source);
    nodes.set(clientNodeId, {
      id: clientNodeId,
      type: "client",
      name: compact(server.source, 100),
      status: "unknown",
      risk: 0,
    });
    addEdge(edges, clientNodeId, "configures", serverNodeId);

    const transportNodeId = createAssetExternalId("transport", server.transport);
    nodes.set(transportNodeId, {
      id: transportNodeId,
      type: "transport",
      name: compact(server.transport, 60),
      status: /https|stdio/i.test(server.transport) ? "trusted" : "attention",
      risk: /https|stdio/i.test(server.transport) ? 0 : 55,
    });
    addEdge(edges, serverNodeId, "connects", transportNodeId);

    const owner = compact(server.owner || "Non attribué", 100);
    const ownerNodeId = createAssetExternalId("identity", owner);
    nodes.set(ownerNodeId, {
      id: ownerNodeId,
      type: "identity",
      name: owner,
      status: owner === "Non attribué" ? "attention" : "trusted",
      risk: owner === "Non attribué" ? 45 : 0,
    });
    addEdge(edges, ownerNodeId, "owns", serverNodeId);

    for (const component of (server.components ?? []).slice(0, 500)) {
      const componentKey = component.purl || `${component.ecosystem}:${component.name}:${component.version ?? "unknown"}`;
      const componentNodeId = createAssetExternalId("component", componentKey);
      const provenanceVerified =
        component.provenance?.registrySignature === "verified" ||
        component.provenance?.slsaProvenance === "verified";
      const vulnerable = Boolean(component.vulnerabilities?.length);
      nodes.set(componentNodeId, {
        id: componentNodeId,
        type: "component",
        name: compact(`${component.name}${component.version ? `@${component.version}` : ""}`, 140),
        status: vulnerable
          ? "critical"
          : provenanceVerified
            ? "trusted"
            : component.pinStatus === "pinned"
              ? "attention"
              : "unknown",
        risk: vulnerable ? 85 : provenanceVerified ? 0 : component.pinStatus === "pinned" ? 25 : 50,
        metadata: {
          ecosystem: component.ecosystem,
          pinStatus: component.pinStatus,
          provenance:
            component.provenance?.slsaProvenance ??
            component.provenance?.registrySignature ??
            "not-checked",
        },
      });
      addEdge(edges, serverNodeId, "depends-on", componentNodeId);
    }

    for (const finding of server.findings.slice(0, 100)) {
      const controlNodeId = createAssetExternalId("control", finding.rule);
      const risk = finding.severity === "critical" ? 100 : finding.severity === "high" ? 75 : 45;
      nodes.set(controlNodeId, {
        id: controlNodeId,
        type: "control",
        name: compact(`${finding.rule} · ${finding.title}`, 150),
        status: finding.severity === "critical" ? "critical" : "attention",
        risk,
        metadata: { severity: finding.severity },
      });
      addEdge(edges, serverNodeId, "violates", controlNodeId);
    }
  }

  return {
    schemaVersion: ASSET_GRAPH_SCHEMA_VERSION,
    generatedAt: (options.generatedAt ?? new Date()).toISOString(),
    source: options.source ?? "browser",
    ...(options.agent ? { agent: options.agent } : {}),
    nodes: [...nodes.values()].slice(0, MAX_ASSET_NODES),
    edges: [...edges.values()].slice(0, MAX_ASSET_EDGES),
  };
}

function cleanMetadata(value: unknown): Record<string, string | number | boolean> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const output: Record<string, string | number | boolean> = {};
  for (const [rawKey, rawValue] of Object.entries(value).slice(0, 20)) {
    const key = compact(rawKey, 50);
    if (!key || /(token|secret|password|authorization|credential|path|url)/i.test(key)) continue;
    if (typeof rawValue === "string") output[key] = compact(rawValue, 160);
    else if (typeof rawValue === "number" && Number.isFinite(rawValue)) output[key] = rawValue;
    else if (typeof rawValue === "boolean") output[key] = rawValue;
  }
  return Object.keys(output).length ? output : undefined;
}

export function parseAssetGraphSnapshot(value: unknown): AiAssetGraphSnapshot {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("invalid-graph");
  const record = value as Record<string, unknown>;
  if (record.schemaVersion !== ASSET_GRAPH_SCHEMA_VERSION) throw new Error("unsupported-graph");
  if (!Array.isArray(record.nodes) || !Array.isArray(record.edges)) throw new Error("invalid-graph");
  if (record.nodes.length > MAX_ASSET_NODES || record.edges.length > MAX_ASSET_EDGES) throw new Error("graph-too-large");

  const nodeIds = new Set<string>();
  const nodes = record.nodes.map((candidate) => {
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) throw new Error("invalid-node");
    const node = candidate as Record<string, unknown>;
    if (
      typeof node.id !== "string" || !/^[a-z-]+:[a-f0-9]{8}$/.test(node.id) ||
      typeof node.type !== "string" || !assetTypes.has(node.type as AiAssetType) ||
      typeof node.name !== "string" || !node.name.trim() || node.name.length > 160 ||
      typeof node.status !== "string" || !statuses.has(node.status as AiAssetStatus) ||
      typeof node.risk !== "number" || !Number.isInteger(node.risk) || node.risk < 0 || node.risk > 100 ||
      nodeIds.has(node.id)
    ) throw new Error("invalid-node");
    nodeIds.add(node.id);
    return {
      id: node.id,
      type: node.type as AiAssetType,
      name: compact(node.name, 160),
      status: node.status as AiAssetStatus,
      risk: node.risk,
      ...(cleanMetadata(node.metadata) ? { metadata: cleanMetadata(node.metadata) } : {}),
    };
  });

  const edges = record.edges.map((candidate) => {
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) throw new Error("invalid-edge");
    const edge = candidate as Record<string, unknown>;
    if (
      typeof edge.id !== "string" || !/^edge:[a-f0-9]{8}$/.test(edge.id) ||
      typeof edge.source !== "string" || !nodeIds.has(edge.source) ||
      typeof edge.target !== "string" || !nodeIds.has(edge.target) ||
      typeof edge.relation !== "string" ||
      !["hosts", "configures", "exposes", "uses", "connects", "owns", "depends-on", "violates", "observed-by"].includes(edge.relation)
    ) throw new Error("invalid-edge");
    return edge as AiAssetEdge;
  });

  const source = ["browser", "trustmap-agent", "runtime"].includes(String(record.source))
    ? record.source as AiAssetGraphSnapshot["source"]
    : "trustmap-agent";
  const generatedAt = typeof record.generatedAt === "string" && Number.isFinite(Date.parse(record.generatedAt))
    ? new Date(record.generatedAt).toISOString()
    : new Date().toISOString();

  let agent: AiAssetGraphSnapshot["agent"];
  if (record.agent && typeof record.agent === "object" && !Array.isArray(record.agent)) {
    const rawAgent = record.agent as Record<string, unknown>;
    if (
      typeof rawAgent.name === "string" && rawAgent.name.trim() &&
      typeof rawAgent.platform === "string" &&
      typeof rawAgent.version === "string"
    ) {
      agent = {
        name: compact(rawAgent.name, 100),
        platform: compact(rawAgent.platform, 40),
        version: compact(rawAgent.version, 32),
      };
    }
  }

  return {
    schemaVersion: ASSET_GRAPH_SCHEMA_VERSION,
    generatedAt,
    source,
    ...(agent ? { agent } : {}),
    nodes,
    edges,
  };
}

export function summarizeAssetGraph(nodes: AiAssetNode[], edges: AiAssetEdge[]): AiAssetGraphSummary {
  const byType = Object.fromEntries([...assetTypes].map((type) => [type, 0])) as Record<AiAssetType, number>;
  for (const node of nodes) byType[node.type] += 1;
  const servers = nodes.filter((node) => node.type === "mcp-server");
  const owned = new Set(edges.filter((edge) => edge.relation === "owns").map((edge) => edge.target));
  return {
    assets: nodes.length,
    critical: nodes.filter((node) => node.status === "critical").length,
    relationships: edges.length,
    coverage: servers.length ? Math.round((servers.filter((node) => owned.has(node.id)).length / servers.length) * 100) : 0,
    byType,
  };
}
