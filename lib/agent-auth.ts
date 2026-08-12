import { ensureAiSecuritySchema, getD1 } from "../db";

export type TrustMapAgentContext = {
  id: string;
  name: string;
  organizationId: string;
  platform: string;
  version: string;
};

function base64Url(bytes: Uint8Array): string {
  let value = "";
  for (const byte of bytes) value += String.fromCharCode(byte);
  return btoa(value).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function createAgentToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return `tm_agent_${base64Url(bytes)}`;
}

export async function hashAgentToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

export async function authenticateAgent(request: Request): Promise<TrustMapAgentContext | null> {
  const authorization = request.headers.get("Authorization") ?? "";
  const match = /^Bearer\s+(tm_agent_[A-Za-z0-9_-]{40,80})$/.exec(authorization);
  if (!match) return null;
  await ensureAiSecuritySchema();
  const tokenHash = await hashAgentToken(match[1]);
  const row = await getD1()
    .prepare(
      `SELECT id, organization_id, name, platform, version
       FROM trustmap_agents
       WHERE token_hash = ? AND revoked_at IS NULL
       LIMIT 1`,
    )
    .bind(tokenHash)
    .first<{
      id: string;
      organization_id: string;
      name: string;
      platform: string;
      version: string;
    }>();
  if (!row) return null;
  return {
    id: row.id,
    organizationId: row.organization_id,
    name: row.name,
    platform: row.platform,
    version: row.version,
  };
}
