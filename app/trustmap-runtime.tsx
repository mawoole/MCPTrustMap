"use client";

import { useEffect, useMemo, useState } from "react";
import type {
  RuntimeDataClass,
  RuntimeDecision,
  RuntimeEvaluation,
  RuntimeOperation,
  RuntimePolicy,
} from "../lib/runtime-policy";

type RuntimeEvent = {
  id: string;
  createdAt: string;
  server: string;
  tool: string;
  operation: string;
  dataClass: string;
  risk: number;
  decision: RuntimeDecision;
  enforced: boolean;
  policyId: string | null;
  reason: string;
};

const decisionLabel: Record<RuntimeDecision, string> = {
  allow: "Autorisé",
  review: "Validation humaine",
  deny: "Bloqué",
  observe: "Observé",
};

export function TrustMapRuntime({
  role,
  onNotify,
}: {
  role: "admin" | "auditor" | "reader";
  onNotify: (message: string) => void;
}) {
  const [policies, setPolicies] = useState<RuntimePolicy[]>([]);
  const [events, setEvents] = useState<RuntimeEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState("");
  const [evaluation, setEvaluation] = useState<RuntimeEvaluation | null>(null);
  const [server, setServer] = useState("Filesystem MCP");
  const [tool, setTool] = useState("write_file");
  const [operation, setOperation] = useState<RuntimeOperation>("write");
  const [dataClass, setDataClass] = useState<RuntimeDataClass>("confidential");
  const [destinationTrust, setDestinationTrust] = useState<"trusted" | "external" | "unknown">("trusted");
  const [risk, setRisk] = useState(65);
  const [containsSensitiveInput, setContainsSensitiveInput] = useState(false);
  const [gatewayOrigin, setGatewayOrigin] = useState("https://app.votre-domaine.tld");

  const load = async () => {
    setLoading(true);
    setError("");
    try {
      const [policiesResponse, eventsResponse] = await Promise.all([
        fetch("/api/runtime/policies", { cache: "no-store" }),
        fetch("/api/runtime/events?limit=100", { cache: "no-store" }),
      ]);
      const policiesBody = await policiesResponse.json() as { error?: string; policies?: RuntimePolicy[] };
      const eventsBody = await eventsResponse.json() as { error?: string; events?: RuntimeEvent[] };
      if (!policiesResponse.ok) throw new Error(policiesBody.error || "Politiques indisponibles.");
      if (!eventsResponse.ok) throw new Error(eventsBody.error || "Journal indisponible.");
      setPolicies(Array.isArray(policiesBody.policies) ? policiesBody.policies : []);
      setEvents(Array.isArray(eventsBody.events) ? eventsBody.events : []);
      setDirty(false);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "TrustMap Runtime est indisponible.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setGatewayOrigin(window.location.origin);
      void load();
    }, 0);
    return () => window.clearTimeout(timer);
  }, []);

  const counters = useMemo(() => ({
    deny: events.filter((event) => event.decision === "deny").length,
    review: events.filter((event) => event.decision === "review").length,
    observe: events.filter((event) => event.decision === "observe").length,
    tools: new Set(events.map((event) => `${event.server}:${event.tool}`)).size,
  }), [events]);

  const gatewayCommand = `$env:TRUSTMAP_AGENT_TOKEN="<jeton-agent>"\nnpm run gateway -- --endpoint ${gatewayOrigin} --server "Filesystem MCP" -- npx -y @modelcontextprotocol/server-filesystem C:\\dossier-autorise`;

  const copyGatewayCommand = async () => {
    try {
      await navigator.clipboard.writeText(gatewayCommand);
      onNotify("Commande de passerelle copiée");
    } catch {
      onNotify("Copie automatique indisponible");
    }
  };

  const patchPolicy = (id: string, patch: Partial<RuntimePolicy>) => {
    setPolicies((current) => current.map((policy) => policy.id === id ? { ...policy, ...patch } : policy));
    setDirty(true);
  };

  const savePolicies = async () => {
    setSaving(true);
    setError("");
    try {
      const response = await fetch("/api/runtime/policies", {
        method: "PUT",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ policies }),
      });
      const body = await response.json() as { error?: string; policies?: RuntimePolicy[] };
      if (!response.ok) throw new Error(body.error || "Enregistrement refusé.");
      setPolicies(body.policies ?? policies);
      setDirty(false);
      onNotify("Politiques Runtime enregistrées");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Les politiques n’ont pas pu être enregistrées.");
    } finally {
      setSaving(false);
    }
  };

  const simulate = async () => {
    setSaving(true);
    setError("");
    setEvaluation(null);
    try {
      const response = await fetch("/api/runtime/evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          agentName: "simulateur-console",
          server,
          tool,
          operation,
          dataClass,
          destinationTrust,
          risk,
          containsSensitiveInput,
          correlationId: crypto.randomUUID(),
        }),
      });
      const body = await response.json() as { error?: string; evaluation?: RuntimeEvaluation };
      if (!body.evaluation) throw new Error(body.error || "La simulation a échoué.");
      setEvaluation(body.evaluation);
      const eventsResponse = await fetch("/api/runtime/events?limit=100", { cache: "no-store" });
      const eventsBody = await eventsResponse.json() as { events?: RuntimeEvent[] };
      if (eventsResponse.ok) setEvents(eventsBody.events ?? []);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "La simulation a échoué.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="module-view runtime-view">
      <div className="module-hero runtime-hero">
        <div>
          <span className="module-badge">TRUSTMAP RUNTIME</span>
          <h2>Décidez avant l’appel d’outil, prouvez après l’exécution.</h2>
          <p>
            Le point de décision central applique les politiques par organisation. Les agents reçoivent une réponse autoriser, bloquer ou demander une validation humaine avant l’action.
          </p>
        </div>
        <div className="runtime-state">
          <span><i aria-hidden="true" /> POINT DE DÉCISION</span>
          <strong>{policies.some((policy) => policy.enabled && policy.mode === "enforce") ? "Application active" : "Observation"}</strong>
          <small>{policies.filter((policy) => policy.enabled).length} politiques actives</small>
        </div>
      </div>

      <div className="module-kpis">
        <article><span>Outils observés</span><strong>{counters.tools}</strong><small>Découverts par l’activité</small></article>
        <article><span>Appels bloqués</span><strong>{counters.deny}</strong><small>Risque contenu</small></article>
        <article><span>Validations</span><strong>{counters.review}</strong><small>Contrôle humain</small></article>
        <article><span>Mode observation</span><strong>{counters.observe}</strong><small>Décisions non appliquées</small></article>
      </div>

      {error ? <p className="form-error" role="alert">{error}</p> : null}

      <div className="runtime-layout">
        <article className="module-card policy-card">
          <div className="module-card-head">
            <div><span className="section-kicker">POLICY AS CODE</span><h3>Politiques d’exécution</h3></div>
            {role === "admin" ? <button className="button primary compact" disabled={!dirty || saving} onClick={savePolicies}>{saving ? "Enregistrement…" : "Enregistrer"}</button> : null}
          </div>
          <div className="policy-list">
            {policies.map((policy) => (
              <article className={`runtime-policy ${policy.enabled ? "enabled" : "disabled"}`} key={policy.id}>
                <div className="runtime-policy-head">
                  <span className={`decision-chip ${policy.effect}`}>{policy.effect === "deny" ? "BLOQUER" : policy.effect === "review" ? "VALIDER" : "AUTORISER"}</span>
                  <code>{policy.id}</code>
                  <label className="policy-toggle"><input type="checkbox" checked={policy.enabled} disabled={role !== "admin"} onChange={(event) => patchPolicy(policy.id, { enabled: event.target.checked })} /><span /></label>
                </div>
                <strong>{policy.name}</strong>
                <p>{policy.description}</p>
                <div className="runtime-policy-foot">
                  <label>Mode<select value={policy.mode} disabled={role !== "admin"} onChange={(event) => patchPolicy(policy.id, { mode: event.target.value as RuntimePolicy["mode"] })}><option value="observe">Observer</option><option value="enforce">Appliquer</option></select></label>
                  <span>Priorité {policy.priority}</span>
                </div>
              </article>
            ))}
            {!policies.length && !loading ? <p className="muted-copy">Aucune politique Runtime.</p> : null}
          </div>
        </article>

        <article className="module-card runtime-simulator">
          <div className="module-card-head"><div><span className="section-kicker">TEST SANS IMPACT</span><h3>Simulateur de décision</h3></div></div>
          <div className="simulator-grid">
            <label>Serveur MCP<input value={server} maxLength={160} onChange={(event) => setServer(event.target.value)} /></label>
            <label>Outil<input value={tool} maxLength={160} onChange={(event) => setTool(event.target.value)} /></label>
            <label>Opération<select value={operation} onChange={(event) => setOperation(event.target.value as RuntimeOperation)}><option value="read">Lecture</option><option value="write">Écriture</option><option value="execute">Exécution</option><option value="admin">Administration</option><option value="unknown">Inconnue</option></select></label>
            <label>Données<select value={dataClass} onChange={(event) => setDataClass(event.target.value as RuntimeDataClass)}><option value="public">Publiques</option><option value="internal">Internes</option><option value="confidential">Confidentielles</option><option value="restricted">Restreintes</option></select></label>
            <label>Destination<select value={destinationTrust} onChange={(event) => setDestinationTrust(event.target.value as typeof destinationTrust)}><option value="trusted">Approuvée</option><option value="external">Externe</option><option value="unknown">Inconnue</option></select></label>
            <label>Risque · {risk}/100<input type="range" min={0} max={100} value={risk} onChange={(event) => setRisk(Number(event.target.value))} /></label>
            <label className="sensitive-check"><input type="checkbox" checked={containsSensitiveInput} onChange={(event) => setContainsSensitiveInput(event.target.checked)} />Contient une donnée sensible</label>
          </div>
          <button className="button primary" disabled={saving || role === "reader" || !server.trim() || !tool.trim()} onClick={simulate}>Évaluer avant exécution</button>
          {evaluation ? (
            <div className={`evaluation-result ${evaluation.decision}`} role="status">
              <span>{decisionLabel[evaluation.decision]}</span>
              <strong>{evaluation.matchedPolicyId ?? "Politique par défaut"}</strong>
              <p>{evaluation.reason}</p>
              {evaluation.wouldDecision ? <small>Décision si appliquée : {decisionLabel[evaluation.wouldDecision]}</small> : null}
            </div>
          ) : null}
        </article>
      </div>

      <article className="module-card runtime-gateway-card">
        <div className="module-card-head">
          <div><span className="section-kicker">PROTECTION LOCALE</span><h3>TrustMap Runtime Gateway</h3></div>
          <span className="gateway-mode">FAIL CLOSED</span>
        </div>
        <p>
          Placez cette passerelle devant un serveur MCP stdio de Claude Desktop ou d’un autre client. Chaque appel d’outil est autorisé par Runtime avant d’atteindre le serveur ; les arguments, résultats et jetons ne quittent jamais le poste.
        </p>
        <pre className="gateway-command"><code>{gatewayCommand}</code></pre>
        <div className="gateway-actions">
          <button className="button secondary compact" type="button" onClick={copyGatewayCommand}>Copier la commande</button>
          <small>Les décisions « bloquer » et « validation humaine » arrêtent l’appel. Une panne du point de décision le bloque également par défaut.</small>
        </div>
      </article>

      <article className="module-card runtime-events-card">
        <div className="module-card-head"><div><span className="section-kicker">JOURNAL D’EXÉCUTION</span><h3>Décisions récentes</h3></div><button className="text-button" onClick={() => void load()}>Actualiser</button></div>
        <div className="runtime-event-table">
          <div className="runtime-event-row runtime-event-head"><span>Décision</span><span>Serveur / outil</span><span>Contexte</span><span>Politique</span><span>Heure</span></div>
          {events.slice(0, 30).map((event) => (
            <div className="runtime-event-row" key={event.id}>
              <span><i className={`runtime-dot ${event.decision}`} />{decisionLabel[event.decision]}</span>
              <span><strong>{event.server}</strong><small>{event.tool}</small></span>
              <span><strong>{event.operation}</strong><small>{event.dataClass} · risque {event.risk}</small></span>
              <code>{event.policyId ?? "DEFAULT"}</code>
              <time>{new Intl.DateTimeFormat("fr-FR", { hour: "2-digit", minute: "2-digit", day: "2-digit", month: "2-digit" }).format(new Date(event.createdAt))}</time>
            </div>
          ))}
          {!events.length ? <div className="table-empty"><span aria-hidden="true">◎</span><strong>Aucune décision enregistrée</strong><p>Lancez une simulation ou connectez un Agent.</p></div> : null}
        </div>
      </article>
    </section>
  );
}
