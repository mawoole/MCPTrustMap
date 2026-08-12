import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_RUNTIME_POLICIES,
  evaluateRuntimeRequest,
  parseRuntimeEvaluationRequest,
  parseRuntimePolicies,
} from "../lib/runtime-policy.ts";

test("blocks restricted data sent to an external destination", () => {
  const evaluation = evaluateRuntimeRequest(DEFAULT_RUNTIME_POLICIES, {
    server: "CRM MCP",
    tool: "export_contacts",
    operation: "read",
    dataClass: "restricted",
    destinationTrust: "external",
    risk: 40,
    containsSensitiveInput: false,
  });
  assert.equal(evaluation.decision, "deny");
  assert.equal(evaluation.matchedPolicyId, "TM-RUN-001");
  assert.equal(evaluation.enforced, true);
});

test("requires human review for mutations", () => {
  const evaluation = evaluateRuntimeRequest(DEFAULT_RUNTIME_POLICIES, {
    server: "Filesystem MCP",
    tool: "write_file",
    operation: "write",
    dataClass: "internal",
    destinationTrust: "trusted",
    risk: 55,
    containsSensitiveInput: false,
  });
  assert.equal(evaluation.decision, "review");
  assert.equal(evaluation.matchedPolicyId, "TM-RUN-003");
});

test("observe mode reports the decision it would enforce", () => {
  const evaluation = evaluateRuntimeRequest(DEFAULT_RUNTIME_POLICIES, {
    server: "Search MCP",
    tool: "search",
    operation: "read",
    dataClass: "internal",
    destinationTrust: "trusted",
    risk: 20,
    containsSensitiveInput: true,
  });
  assert.equal(evaluation.decision, "observe");
  assert.equal(evaluation.wouldDecision, "deny");
  assert.equal(evaluation.enforced, false);
});

test("validates runtime request and policy payloads", () => {
  const request = parseRuntimeEvaluationRequest({
    server: "GitHub MCP",
    tool: "create_issue",
    operation: "write",
    dataClass: "internal",
    destinationTrust: "trusted",
    risk: 60,
    containsSensitiveInput: false,
  });
  assert.equal(request.tool, "create_issue");
  assert.equal(parseRuntimePolicies(DEFAULT_RUNTIME_POLICIES).length, 4);
  assert.throws(() => parseRuntimeEvaluationRequest({ ...request, risk: 101 }), /invalid-runtime-request/);
});
