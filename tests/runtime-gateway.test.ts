import assert from "node:assert/strict";
import test from "node:test";
import {
  authorizeRuntimeGatewayMessage,
  inferRuntimeOperation,
  inferRuntimeRisk,
  sanitizeGatewayEnvironment,
  type RuntimeGatewayOptions,
} from "../lib/runtime-gateway.ts";

const options: RuntimeGatewayOptions = {
  endpoint: "https://trustmap.example.com",
  token: "secret-agent-token",
  server: "Filesystem MCP",
  agentName: "poste-test",
  dataClass: "internal",
  destinationTrust: "unknown",
  containsSensitiveInput: false,
  failOpen: false,
  allowReview: false,
  timeoutMs: 1_000,
};

function decisionFetch(decision: "allow" | "review" | "deny" | "observe") {
  return async (_input: string | URL | Request, init?: RequestInit) => {
    const payload = JSON.parse(String(init?.body)) as Record<string, unknown>;
    assert.equal(payload.server, "Filesystem MCP");
    assert.equal(payload.tool, "write_file");
    assert.equal("arguments" in payload, false);
    assert.equal("token" in payload, false);
    assert.equal(new Headers(init?.headers).get("Authorization"), "Bearer secret-agent-token");
    return Response.json({
      evaluation: {
        decision,
        enforced: decision !== "observe",
        matchedPolicyId: decision === "allow" ? null : "TM-RUN-TEST",
        matchedPolicyName: "Test",
        reason: `Décision ${decision}`,
      },
    }, { status: decision === "deny" ? 403 : 200 });
  };
}

test("classifies tool operations and assigns conservative risk", () => {
  assert.equal(inferRuntimeOperation("read_file"), "read");
  assert.equal(inferRuntimeOperation("write_file"), "write");
  assert.equal(inferRuntimeOperation("shell_execute"), "execute");
  assert.equal(inferRuntimeOperation("grant_permission"), "admin");
  assert.equal(inferRuntimeOperation("custom_tool"), "unknown");
  assert.equal(inferRuntimeRisk("execute"), 85);
});

test("forwards non-tool JSON-RPC messages without contacting Runtime", async () => {
  let contacted = false;
  const result = await authorizeRuntimeGatewayMessage(
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    options,
    async () => { contacted = true; return Response.json({}); },
  );
  assert.equal(result.action, "forward");
  assert.equal(contacted, false);
});

test("forwards an allowed tool call using metadata only", async () => {
  const line = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "write_file", arguments: { content: "private" } } });
  const result = await authorizeRuntimeGatewayMessage(line, options, decisionFetch("allow"));
  assert.equal(result.action, "forward");
  assert.equal(result.evaluation?.decision, "allow");
});

test("blocks deny and review decisions locally", async () => {
  const line = JSON.stringify({ jsonrpc: "2.0", id: "call-3", method: "tools/call", params: { name: "write_file", arguments: { secret: "never-forwarded" } } });
  const denied = await authorizeRuntimeGatewayMessage(line, options, decisionFetch("deny"));
  const review = await authorizeRuntimeGatewayMessage(line, options, decisionFetch("review"));
  assert.equal(denied.action, "block");
  assert.equal((denied.response?.error as { code: number }).code, -32001);
  assert.equal(review.action, "block");
  assert.equal((review.response?.error as { code: number }).code, -32002);
  assert.equal(JSON.stringify(denied.response).includes("never-forwarded"), false);
});

test("fails closed on an unavailable decision point unless explicitly opened", async () => {
  const line = JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "write_file" } });
  const unavailable = async () => { throw new Error("offline"); };
  const closed = await authorizeRuntimeGatewayMessage(line, options, unavailable);
  const opened = await authorizeRuntimeGatewayMessage(line, { ...options, failOpen: true }, unavailable);
  assert.equal(closed.action, "block");
  assert.equal((closed.response?.error as { code: number }).code, -32003);
  assert.equal(opened.action, "forward");
});

test("never passes the enrollment token to the protected MCP process", () => {
  const environment = sanitizeGatewayEnvironment({ TRUSTMAP_AGENT_TOKEN: "top-secret", PATH: "bin" });
  assert.equal(environment.TRUSTMAP_AGENT_TOKEN, undefined);
  assert.equal(environment.PATH, "bin");
});
