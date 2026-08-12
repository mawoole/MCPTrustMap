#!/usr/bin/env node

import { spawn } from "node:child_process";
import { hostname } from "node:os";
import { createInterface } from "node:readline";
import {
  authorizeRuntimeGatewayMessage,
  sanitizeGatewayEnvironment,
  type RuntimeGatewayOptions,
} from "../lib/runtime-gateway.ts";
import type { RuntimeDataClass, RuntimeEvaluationRequest } from "../lib/runtime-policy.ts";

type GatewayCommand = RuntimeGatewayOptions & {
  command: string;
  commandArguments: string[];
};

function help(): string {
  return `TrustMap Runtime Gateway

Intercepte les appels tools/call d'un serveur MCP stdio et consulte les
politiques MCP TrustMap avant de les transmettre.

Usage:
  $env:TRUSTMAP_AGENT_TOKEN="<jeton>"
  npm run gateway -- --endpoint https://trustmap.example.com --server "Filesystem MCP" -- npx -y @modelcontextprotocol/server-filesystem C:\\dossier

Options:
  --endpoint <url>            URL publique de MCP TrustMap
  --server <nom>              Nom stable du serveur MCP
  --agent-name <nom>          Identité du poste (défaut : nom de la machine)
  --data-class <classe>       public, internal, confidential ou restricted
  --destination-trust <type>  trusted, external ou unknown (défaut : unknown)
  --risk <0-100>              Risque fixe ; sinon calculé d'après le nom de l'outil
  --sensitive-input           Marque tous les appels comme contenant une entrée sensible
  --timeout <ms>              Délai du point de décision, de 100 à 30000 (défaut : 3000)
  --allow-review              Transmet les décisions review ; bloquées par défaut
  --fail-open                 Transmet uniquement si le service est indisponible ; fermé par défaut
  --help                      Affiche cette aide

Le séparateur -- est obligatoire avant la commande du serveur MCP. Le jeton
n'est jamais transmis au processus enfant, ni écrit dans les journaux.`;
}

function valueAfter(args: string[], index: number, label: string): string {
  const value = args[index + 1];
  if (!value || value.startsWith("--")) throw new Error(`${label} exige une valeur.`);
  return value;
}

function parseArguments(args: string[]): GatewayCommand | null {
  if (args.includes("--help")) {
    process.stdout.write(`${help()}\n`);
    return null;
  }
  const separator = args.indexOf("--");
  if (separator < 0 || separator === args.length - 1) {
    throw new Error("Ajoutez -- puis la commande du serveur MCP à protéger.");
  }
  const gatewayArgs = args.slice(0, separator);
  const commandArguments = args.slice(separator + 1);
  let endpoint = process.env.TRUSTMAP_ENDPOINT?.trim() ?? "";
  let server = "";
  let agentName = process.env.TRUSTMAP_AGENT_NAME?.trim() || hostname();
  let dataClass: RuntimeDataClass = "internal";
  let destinationTrust: RuntimeEvaluationRequest["destinationTrust"] = "unknown";
  let risk: number | undefined;
  let containsSensitiveInput = false;
  let timeoutMs = 3_000;
  let allowReview = false;
  let failOpen = false;

  for (let index = 0; index < gatewayArgs.length; index += 1) {
    const argument = gatewayArgs[index];
    if (argument === "--endpoint") endpoint = valueAfter(gatewayArgs, index++, argument);
    else if (argument === "--server") server = valueAfter(gatewayArgs, index++, argument);
    else if (argument === "--agent-name") agentName = valueAfter(gatewayArgs, index++, argument);
    else if (argument === "--data-class") {
      const value = valueAfter(gatewayArgs, index++, argument);
      if (!["public", "internal", "confidential", "restricted"].includes(value)) throw new Error("--data-class est invalide.");
      dataClass = value as RuntimeDataClass;
    } else if (argument === "--destination-trust") {
      const value = valueAfter(gatewayArgs, index++, argument);
      if (!["trusted", "external", "unknown"].includes(value)) throw new Error("--destination-trust est invalide.");
      destinationTrust = value as typeof destinationTrust;
    } else if (argument === "--risk") {
      risk = Number(valueAfter(gatewayArgs, index++, argument));
      if (!Number.isInteger(risk) || risk < 0 || risk > 100) throw new Error("--risk doit être compris entre 0 et 100.");
    } else if (argument === "--timeout") {
      timeoutMs = Number(valueAfter(gatewayArgs, index++, argument));
      if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30_000) throw new Error("--timeout doit être compris entre 100 et 30000 ms.");
    } else if (argument === "--sensitive-input") containsSensitiveInput = true;
    else if (argument === "--allow-review") allowReview = true;
    else if (argument === "--fail-open") failOpen = true;
    else throw new Error(`Option inconnue : ${argument}`);
  }

  const token = process.env.TRUSTMAP_AGENT_TOKEN?.trim() ?? "";
  if (!token) throw new Error("TRUSTMAP_AGENT_TOKEN est obligatoire.");
  if (!endpoint) throw new Error("--endpoint ou TRUSTMAP_ENDPOINT est obligatoire.");
  if (!server.trim()) throw new Error("--server est obligatoire.");
  const endpointUrl = new URL(endpoint);
  if (endpointUrl.protocol !== "https:" && !["localhost", "127.0.0.1", "::1"].includes(endpointUrl.hostname)) {
    throw new Error("L'endpoint doit utiliser HTTPS, sauf pour le développement local.");
  }

  return {
    endpoint: endpointUrl.origin,
    token,
    server: server.trim().slice(0, 160),
    agentName: agentName.trim().slice(0, 120),
    dataClass,
    destinationTrust,
    containsSensitiveInput,
    risk,
    timeoutMs,
    allowReview,
    failOpen,
    command: commandArguments[0],
    commandArguments: commandArguments.slice(1),
  };
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  if (!options) return;
  const child = spawn(options.command, options.commandArguments, {
    stdio: ["pipe", "pipe", "pipe"],
    shell: false,
    windowsHide: true,
    env: sanitizeGatewayEnvironment(process.env),
  });
  const closePromise = new Promise<number>((resolveExit) => child.once("close", (code) => resolveExit(code ?? 0)));
  child.stdout.pipe(process.stdout, { end: false });
  child.stderr.pipe(process.stderr, { end: false });
  child.once("error", (error) => process.stderr.write(`Serveur MCP impossible à démarrer : ${error.message}\n`));

  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  child.once("close", () => input.close());
  for await (const line of input) {
    const result = await authorizeRuntimeGatewayMessage(line, options);
    if (result.action === "forward") {
      if (!child.stdin.destroyed) child.stdin.write(`${line}\n`);
      continue;
    }
    if (result.response) process.stdout.write(`${JSON.stringify(result.response)}\n`);
    if (result.action === "block") {
      process.stderr.write(`MCP TrustMap · appel bloqué · corrélation ${result.correlationId ?? "indisponible"}\n`);
    }
  }
  if (!child.stdin.destroyed) child.stdin.end();
  const exitCode = await closePromise;
  if (exitCode !== 0) process.exitCode = exitCode;
}

void main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : "Échec de la passerelle Runtime."}\n`);
  process.exitCode = 1;
});
