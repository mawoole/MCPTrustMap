#!/usr/bin/env node

import { hostname } from "node:os";
import { resolve } from "node:path";
import { auditConfiguration } from "../lib/audit-engine.ts";
import { createAssetGraphFromServers } from "../lib/asset-graph.ts";
import { collectInventory } from "../lib/collector.ts";

type AgentOptions = {
  endpoint: string;
  intervalSeconds?: number;
  name: string;
  probe: boolean;
  token: string;
  workspace: string;
};

function help() {
  return `TrustMap Agent

Usage:
  $env:TRUSTMAP_AGENT_TOKEN="<jeton>"
  npm run agent -- --endpoint https://trustmap.example.com --name poste-daniel

Options:
  --endpoint <url>       URL publique de MCP TrustMap
  --name <nom>           Nom lisible de l’agent (défaut : nom du poste)
  --workspace <dossier>  Workspace à inventorier (défaut : dossier courant)
  --probe                Vérifie passivement les endpoints MCP HTTPS
  --interval <secondes>  Répète la synchronisation (minimum : 60)
  --help                 Affiche cette aide

Le jeton doit être fourni avec TRUSTMAP_AGENT_TOKEN. Il n’est jamais écrit dans
l’inventaire ni affiché dans les journaux.`;
}

function argumentValue(args: string[], index: number, label: string): string {
  const value = args[index + 1];
  if (!value || value.startsWith("--")) throw new Error(`${label} exige une valeur.`);
  return value;
}

function parseArguments(args: string[]): AgentOptions {
  if (args.includes("--help")) {
    process.stdout.write(`${help()}\n`);
    process.exit(0);
  }
  let endpoint = process.env.TRUSTMAP_ENDPOINT?.trim() ?? "";
  let name = process.env.TRUSTMAP_AGENT_NAME?.trim() || hostname();
  let workspace = process.cwd();
  let probe = false;
  let intervalSeconds: number | undefined;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (argument === "--endpoint") endpoint = argumentValue(args, index++, argument);
    else if (argument === "--name") name = argumentValue(args, index++, argument);
    else if (argument === "--workspace") workspace = resolve(argumentValue(args, index++, argument));
    else if (argument === "--interval") {
      intervalSeconds = Number(argumentValue(args, index++, argument));
      if (!Number.isInteger(intervalSeconds) || intervalSeconds < 60 || intervalSeconds > 86_400) {
        throw new Error("--interval doit être compris entre 60 et 86400 secondes.");
      }
    } else if (argument === "--probe") probe = true;
    else throw new Error(`Option inconnue : ${argument}`);
  }
  const token = process.env.TRUSTMAP_AGENT_TOKEN?.trim() ?? "";
  if (!token) throw new Error("TRUSTMAP_AGENT_TOKEN est obligatoire.");
  if (!endpoint) throw new Error("--endpoint ou TRUSTMAP_ENDPOINT est obligatoire.");
  const url = new URL(endpoint);
  if (url.protocol !== "https:" && !["localhost", "127.0.0.1", "::1"].includes(url.hostname)) {
    throw new Error("L’endpoint doit utiliser HTTPS, sauf pour le développement local.");
  }
  return {
    endpoint: url.origin,
    intervalSeconds,
    name: name.trim().slice(0, 100),
    probe,
    token,
    workspace,
  };
}

async function synchronize(options: AgentOptions) {
  const inventory = await collectInventory({
    workspace: options.workspace,
    probe: options.probe,
    scanLockfiles: true,
  });
  const audited = auditConfiguration(JSON.stringify(inventory));
  const snapshot = createAssetGraphFromServers(audited, {
    source: "trustmap-agent",
    generatedAt: new Date(inventory.generatedAt),
    agent: {
      name: options.name,
      platform: process.platform,
      version: "1.0.0",
    },
  });
  const response = await fetch(new URL("/api/agent-ingest", options.endpoint), {
    method: "POST",
    headers: {
      Authorization: `Bearer ${options.token}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify(snapshot),
  });
  const body = await response.json() as { error?: string; stored?: { nodes?: number; edges?: number } };
  if (!response.ok) throw new Error(body.error || `Synchronisation refusée (${response.status}).`);
  process.stdout.write(
    `${new Date().toISOString()} · ${audited.length} serveur${audited.length === 1 ? "" : "s"}, ` +
    `${body.stored?.nodes ?? snapshot.nodes.length} actifs et ${body.stored?.edges ?? snapshot.edges.length} relations synchronisés.\n`,
  );
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  do {
    try {
      await synchronize(options);
    } catch (error) {
      process.stderr.write(`${error instanceof Error ? error.message : "Échec de synchronisation."}\n`);
      if (!options.intervalSeconds) process.exitCode = 1;
    }
    if (!options.intervalSeconds) break;
    await new Promise((resolveDelay) => setTimeout(resolveDelay, options.intervalSeconds! * 1_000));
  } while (true);
}

void main();
