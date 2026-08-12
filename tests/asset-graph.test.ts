import assert from "node:assert/strict";
import test from "node:test";
import {
  createAssetGraphFromServers,
  parseAssetGraphSnapshot,
  summarizeAssetGraph,
} from "../lib/asset-graph.ts";
import type { McpServer } from "../lib/audit-engine.ts";

const servers: McpServer[] = [
  {
    id: "server-a",
    name: "Filesystem MCP",
    owner: "Équipe Produit",
    transport: "Stdio",
    source: "Claude Desktop",
    score: 35,
    status: "critical",
    controls: 2,
    lastScan: "maintenant",
    findings: [
      {
        id: "finding-a",
        severity: "critical",
        title: "Périmètre trop large",
        description: "Description",
        remediation: "Correction",
        snippet: "secret-value",
        rule: "MCP-AUTHZ-03",
      },
    ],
  },
];

test("builds a stable graph without configuration snippets", () => {
  const graph = createAssetGraphFromServers(servers, {
    source: "trustmap-agent",
    generatedAt: new Date("2026-08-12T10:00:00.000Z"),
    agent: { name: "poste-test", platform: "win32", version: "1.0.0" },
  });
  assert.equal(graph.schemaVersion, "1.0");
  assert.ok(graph.nodes.some((node) => node.type === "agent"));
  assert.ok(graph.nodes.some((node) => node.type === "mcp-server"));
  assert.ok(graph.edges.some((edge) => edge.relation === "violates"));
  assert.doesNotMatch(JSON.stringify(graph), /secret-value/);
  assert.deepEqual(parseAssetGraphSnapshot(graph), graph);
});

test("summarizes ownership and critical assets", () => {
  const graph = createAssetGraphFromServers(servers);
  const summary = summarizeAssetGraph(graph.nodes, graph.edges);
  assert.equal(summary.byType["mcp-server"], 1);
  assert.equal(summary.coverage, 100);
  assert.ok(summary.critical >= 1);
});

test("rejects dangling graph edges", () => {
  const graph = createAssetGraphFromServers(servers);
  graph.edges[0] = { ...graph.edges[0], target: "tool:deadbeef" };
  assert.throws(() => parseAssetGraphSnapshot(graph), /invalid-edge/);
});
