"use client";

import { useEffect, useMemo, useState } from "react";
import type { McpServer } from "../lib/audit-engine";
import {
  createAssetGraphFromServers,
  summarizeAssetGraph,
  type AiAssetEdge,
  type AiAssetNode,
  type AiAssetType,
} from "../lib/asset-graph";

type AgentRecord = {
  id: string;
  name: string;
  platform: string;
  version: string;
  tokenPrefix: string;
  createdAt: string;
  lastSeenAt: string | null;
  revokedAt: string | null;
};

const typeLabel: Record<AiAssetType, string> = {
  agent: "Agents",
  client: "Clients IA",
  "mcp-server": "Serveurs MCP",
  tool: "Outils observés",
  model: "Modèles",
  "data-source": "Sources de données",
  component: "Composants",
  identity: "Responsables",
  transport: "Transports",
  control: "Contrôles",
};

const relationLabel: Record<AiAssetEdge["relation"], string> = {
  hosts: "héberge",
  configures: "configure",
  exposes: "expose",
  uses: "utilise",
  connects: "se connecte via",
  owns: "est responsable de",
  "depends-on": "dépend de",
  violates: "enfreint",
  "observed-by": "est observé par",
};

export function TrustMapAgent({
  servers,
  role,
  onNotify,
}: {
  servers: McpServer[];
  role: "admin" | "auditor" | "reader";
  onNotify: (message: string) => void;
}) {
  const [nodes, setNodes] = useState<AiAssetNode[]>([]);
  const [edges, setEdges] = useState<AiAssetEdge[]>([]);
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [observedAt, setObservedAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [agentName, setAgentName] = useState("");
  const [issuedToken, setIssuedToken] = useState("");
  const [origin, setOrigin] = useState("https://app.votre-domaine.tld");

  const load = async () => {
    setLoading(true);
    setError("");
    try {
      const [graphResponse, agentsResponse] = await Promise.all([
        fetch("/api/asset-graph", { cache: "no-store" }),
        fetch("/api/agents", { cache: "no-store" }),
      ]);
      const graphBody = await graphResponse.json() as {
        error?: string;
        nodes?: AiAssetNode[];
        edges?: AiAssetEdge[];
        observedAt?: string | null;
      };
      const agentsBody = await agentsResponse.json() as { error?: string; agents?: AgentRecord[] };
      if (!graphResponse.ok) throw new Error(graphBody.error || "Graphe indisponible.");
      if (!agentsResponse.ok) throw new Error(agentsBody.error || "Agents indisponibles.");
      setNodes(Array.isArray(graphBody.nodes) ? graphBody.nodes : []);
      setEdges(Array.isArray(graphBody.edges) ? graphBody.edges : []);
      setObservedAt(graphBody.observedAt ?? null);
      setAgents(Array.isArray(agentsBody.agents) ? agentsBody.agents : []);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Le centre Agent est indisponible.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setOrigin(window.location.origin);
      void load();
    }, 0);
    return () => window.clearTimeout(timer);
  }, []);

  const summary = useMemo(() => summarizeAssetGraph(nodes, edges), [edges, nodes]);
  const nodeMap = useMemo(() => new Map(nodes.map((node) => [node.id, node])), [nodes]);
  const grouped = useMemo(() => {
    const groups = new Map<AiAssetType, AiAssetNode[]>();
    for (const node of nodes) groups.set(node.type, [...(groups.get(node.type) ?? []), node]);
    return [...groups.entries()].sort((left, right) => right[1].length - left[1].length);
  }, [nodes]);

  const syncBrowserGraph = async () => {
    setBusy(true);
    setError("");
    try {
      const snapshot = createAssetGraphFromServers(servers, { source: "browser" });
      const response = await fetch("/api/asset-graph", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(snapshot),
      });
      const body = await response.json() as { error?: string };
      if (!response.ok) throw new Error(body.error || "Synchronisation refusée.");
      await load();
      onNotify("AI Asset Graph synchronisé sans configuration ni secret");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Le graphe n’a pas pu être synchronisé.");
    } finally {
      setBusy(false);
    }
  };

  const enrollAgent = async () => {
    if (!agentName.trim()) return;
    setBusy(true);
    setError("");
    setIssuedToken("");
    try {
      const response = await fetch("/api/agents", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ name: agentName, platform: "windows", version: "1.0.0" }),
      });
      const body = await response.json() as { error?: string; token?: string };
      if (!response.ok || !body.token) throw new Error(body.error || "Enrôlement refusé.");
      setIssuedToken(body.token);
      setAgentName("");
      await load();
      onNotify("Agent enrôlé · copiez maintenant son jeton unique");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "L’agent n’a pas pu être enrôlé.");
    } finally {
      setBusy(false);
    }
  };

  const revokeAgent = async (id: string) => {
    setBusy(true);
    try {
      const response = await fetch(`/api/agents?id=${encodeURIComponent(id)}`, { method: "DELETE" });
      const body = await response.json() as { error?: string };
      if (!response.ok) throw new Error(body.error || "Révocation refusée.");
      await load();
      onNotify("Jeton de l’agent révoqué");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "L’agent n’a pas pu être révoqué.");
    } finally {
      setBusy(false);
    }
  };

  const copy = async (value: string, message: string) => {
    await navigator.clipboard.writeText(value);
    onNotify(message);
  };

  return (
    <section className="module-view agent-view">
      <div className="module-hero agent-hero">
        <div>
          <span className="module-badge">TRUSTMAP AGENT · AI ASSET GRAPH</span>
          <h2>Voyez les relations de confiance avant qu’elles ne deviennent des chemins d’attaque.</h2>
          <p>
            L’Agent inventorie le poste sans exécuter les serveurs stdio. Le contrôle central reçoit uniquement des actifs assainis, leurs risques et leurs relations.
          </p>
        </div>
        <div className="module-actions">
          <button className="button primary" disabled={busy || role === "reader"} onClick={syncBrowserGraph}>
            {busy ? "Synchronisation…" : "Synchroniser l’inventaire actuel"}
          </button>
          <button className="button secondary" disabled={loading} onClick={() => void load()}>
            Actualiser
          </button>
        </div>
      </div>

      <div className="module-kpis">
        <article><span>Actifs IA</span><strong>{summary.assets}</strong><small>{summary.byType["mcp-server"]} serveurs MCP</small></article>
        <article><span>Relations</span><strong>{summary.relationships}</strong><small>Chemins de confiance</small></article>
        <article><span>Actifs critiques</span><strong>{summary.critical}</strong><small>À isoler ou corriger</small></article>
        <article><span>Responsabilité</span><strong>{summary.coverage}%</strong><small>Serveurs attribués</small></article>
      </div>

      {error ? <p className="form-error" role="alert">{error}</p> : null}

      <div className="agent-layout">
        <article className="module-card asset-graph-card">
          <div className="module-card-head">
            <div><span className="section-kicker">CARTE DE CONFIANCE</span><h3>AI Asset Graph</h3></div>
            <small>{observedAt ? `Observé ${new Intl.DateTimeFormat("fr-FR", { dateStyle: "short", timeStyle: "short" }).format(new Date(observedAt))}` : "Aucun inventaire central"}</small>
          </div>
          {nodes.length ? (
            <div className="asset-lanes">
              {grouped.slice(0, 8).map(([type, items]) => (
                <section className="asset-lane" key={type}>
                  <header><strong>{typeLabel[type]}</strong><span>{items.length}</span></header>
                  <div>
                    {items.slice(0, 6).map((node) => (
                      <article className={`asset-node ${node.status}`} key={node.id}>
                        <i aria-hidden="true" />
                        <span><strong>{node.name}</strong><small>Risque {node.risk}/100</small></span>
                      </article>
                    ))}
                    {items.length > 6 ? <small className="asset-more">+ {items.length - 6} autres</small> : null}
                  </div>
                </section>
              ))}
            </div>
          ) : (
            <div className="approval-empty"><span aria-hidden="true">◎</span><div><strong>Aucun graphe central</strong><p>Synchronisez l’inventaire courant ou enrôlez un Agent.</p></div></div>
          )}
        </article>

        <article className="module-card relationship-card">
          <div className="module-card-head"><div><span className="section-kicker">CHEMINS</span><h3>Relations à risque</h3></div></div>
          <div className="relationship-list">
            {edges
              .filter((edge) => (nodeMap.get(edge.source)?.risk ?? 0) >= 50 || (nodeMap.get(edge.target)?.risk ?? 0) >= 50)
              .slice(0, 12)
              .map((edge) => (
                <div key={edge.id}>
                  <strong>{nodeMap.get(edge.source)?.name ?? edge.source}</strong>
                  <span>{relationLabel[edge.relation]}</span>
                  <strong>{nodeMap.get(edge.target)?.name ?? edge.target}</strong>
                </div>
              ))}
            {!edges.length ? <p className="muted-copy">Les relations apparaîtront après la première synchronisation.</p> : null}
          </div>
        </article>
      </div>

      <article className="module-card enrollment-card">
        <div className="module-card-head"><div><span className="section-kicker">COLLECTE CONTINUE</span><h3>Agents enrôlés</h3></div><span className="count-badge">{agents.filter((agent) => !agent.revokedAt).length}</span></div>
        {role === "admin" ? (
          <div className="enrollment-form">
            <label>Nom du poste ou de l’environnement<input value={agentName} maxLength={100} placeholder="Ex. poste-daniel ou production-eu" onChange={(event) => setAgentName(event.target.value)} /></label>
            <button className="button primary" disabled={busy || !agentName.trim()} onClick={enrollAgent}>Créer un jeton d’enrôlement</button>
          </div>
        ) : null}
        {issuedToken ? (
          <div className="issued-token" role="status">
            <div><strong>Jeton affiché une seule fois</strong><p>Conservez-le dans une variable d’environnement du poste, jamais dans Git.</p></div>
            <code>{issuedToken}</code>
            <button className="button secondary compact" onClick={() => void copy(issuedToken, "Jeton copié")}>Copier le jeton</button>
            <pre>{`$env:TRUSTMAP_AGENT_TOKEN="<jeton>"\nnpm run agent -- --endpoint ${origin} --name poste-daniel --interval 300`}</pre>
          </div>
        ) : null}
        <div className="agent-list">
          {agents.map((agent) => (
            <div className={`agent-row ${agent.revokedAt ? "revoked" : ""}`} key={agent.id}>
              <span className="agent-state" aria-hidden="true" />
              <div><strong>{agent.name}</strong><small>{agent.platform} · {agent.tokenPrefix}</small></div>
              <span>{agent.revokedAt ? "Révoqué" : agent.lastSeenAt ? `Vu le ${new Intl.DateTimeFormat("fr-FR", { dateStyle: "short", timeStyle: "short" }).format(new Date(agent.lastSeenAt))}` : "En attente"}</span>
              {role === "admin" && !agent.revokedAt ? <button className="text-button" disabled={busy} onClick={() => void revokeAgent(agent.id)}>Révoquer</button> : null}
            </div>
          ))}
          {!agents.length ? <p className="muted-copy">Aucun agent permanent n’est encore enrôlé.</p> : null}
        </div>
      </article>
    </section>
  );
}
