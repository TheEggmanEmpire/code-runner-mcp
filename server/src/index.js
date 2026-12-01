// Code Runner MCP server.
//
//   POST /mcp            MCP over Streamable HTTP (stateless: every request stands alone,
//                        so redeploys and several clients need no session bookkeeping)
//   GET  /health         liveness and a short capability summary (no secrets)
//   WS   /extension     the Browser Renegade connection
//   /renegade/*         authenticated browser pairing and devices
//   /f /p /w             signed links for the user: downloads, previews, workspace page
//
// Who is calling: the API key proves the client (LibreChat, Hermes) is ours; the
// client names the end user in X-User-ID and may pick a workspace with
// X-Workspace. Both are trusted because only the client holds the key.

import http from "node:http";
import crypto from "node:crypto";
import path from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { config, parseSecrets } from "./config.js";
import { getWorkspace, workspaceUser } from "./sessions.js";
import { initSandbox, sandboxReport } from "./sandbox.js";
import { listTools, callTool, INSTRUCTIONS, startScheduler, stopScheduler } from "./tools.js";
import { createHubCore } from "./renegade/core.mjs";
import { isDeviceId } from "./renegade/devices.mjs";
import { handleWeb } from "./web.js";
import { guardedCall } from "./guard.js";
import { shutdownRunner, localLanguages } from "./runner.js";
// Auth for every MCP endpoint: Bearer key, HTTP Basic, or OAuth 2.1 (claude.ai-style
// connectors). Other endpoints reuse checkAuth/requireAuth with { resource: "/their/path" }.
import { handleAuthHttp, checkAuth, logAuthStatus } from "./mcp-auth.js";
import { reaListTools, reaCallTool, shutdownRea, reaAvailable } from "./rea.js";

const VERSION = "1.0.0";
const REA_NOTE = () => (config.reaTools === "compact"
  ? "\n- Reverse engineering (REA, about 140 tools): rea_find lists them and shows one tool's parameters, rea_call runs one. They read files from the same workspace (relative paths), so download or upload the target there first."
  : "\n- Reverse engineering: the other tools (open_binary, analyze_javascript_application, inspect_*, trace_*, ...) are REA. They read files from the same workspace (relative paths), so download or upload the target there first.");
let renegade;
const loggedBrowserCollisions = new Set();
const MCP_BODY_MAX = 64 * 1024 * 1024;   // `files` may carry base64 content

function json(res, status, body, headers = {}) {
  const buf = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { "Content-Type": "application/json", "Content-Length": buf.length, "Cache-Control": "no-store", ...headers });
  res.end(buf);
}

function readBody(req, max) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > max) { reject(Object.assign(new Error("request body too large"), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

const header = (req, name) => { const v = req.headers[name]; return Array.isArray(v) ? v[0] : v; };

// The prefix keeps user IDs distinct from the hub's reserved shared-owner value.
const browserIdentity = user => "cr-" + crypto.createHash("sha256").update(user).digest("base64url");

function availableBrowserTools(reserved, scope) {
  return renegade.list(scope).filter(({ name }) => {
    if (name.startsWith("crb_")) return false;
    if (!reserved.has(name)) return true;
    if (!loggedBrowserCollisions.has(name)) {
      loggedBrowserCollisions.add(name);
      console.warn("Browser Renegade tool skipped because Code Runner already provides " + JSON.stringify(name));
    }
    return false;
  });
}

// One MCP server object per request: it carries that request's user, workspace and secrets.
function mcpServerFor(req) {
  const user = header(req, "x-user-id") || "default";
  const ws = getWorkspace(user, header(req, "x-workspace") || "main");
  const secrets = { ...config.codeSecrets, ...parseSecrets(header(req, "x-code-secrets")) };

  const server = new Server({ name: "code-runner", version: VERSION }, { capabilities: { tools: {} }, instructions: INSTRUCTIONS + (reaAvailable() ? REA_NOTE() : "") });
  const ownTools = listTools();
  const own = new Set(ownTools.map(({ name }) => name));
  const clientId = browserIdentity(ws.user);
  const scope = { user: clientId };
  async function browserTools() {
    const rea = await reaListTools(ws, [...own]);
    const reserved = new Set([...own, ...rea.map(({ name }) => name)]);
    return { rea, browser: availableBrowserTools(reserved, scope) };
  }
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const { rea, browser } = await browserTools();
    return { tools: [...ownTools, ...rea, ...browser] };
  });
  server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    const name = String(request.params.name);
    const token = request.params._meta && request.params._meta.progressToken;
    let n = 0;
    // Output while a run is going, for clients that asked for progress.
    const progress = (message) => {
      if (token === undefined || !message) return;
      extra.sendNotification({ method: "notifications/progress", params: { progressToken: token, progress: ++n, message: String(message).slice(-2000) } }).catch(() => {});
    };
    if (!own.has(name)) {
      if (renegade.list(scope).some((tool) => tool.name === name) && (await browserTools()).browser.some((tool) => tool.name === name)) {
        return guardedCall(ws, name, () => renegade.call(name, request.params.arguments ?? {}, {
          ...scope, clientName: "Code Runner MCP", clientId, signal: extra.signal, onProgress: progress,
        }));
      }
      if (reaAvailable()) {
        const label = name === "rea_call" ? "rea:" + String((request.params.arguments || {}).tool || "?").slice(0, 60) : name;
        return guardedCall(ws, label, () => reaCallTool(ws, request.params, extra));
      }
    }
    return guardedCall(ws, name, () => callTool(name, request.params.arguments, { ws, user: ws.user, secrets, progress, signal: extra.signal, browser: renegade, browserClientId: clientId }));
  });
  return server;
}

async function handleMcp(req, res) {
  const gate = checkAuth(req, { resource: "/mcp" });
  if (!gate.ok) {
    // A refused client usually shows nothing but a chat that stops: leave a trace (never the credential).
    // A request without any credential is the normal first step of an OAuth sign-in and is not logged.
    if (req.headers.authorization || req.headers["x-api-key"]) console.log("auth refused " + gate.status + " " + req.method + " /mcp (a credential was sent and not accepted; the client has to sign in again)");
    return json(res, gate.status, gate.body, gate.headers);
  }
  if (req.method !== "POST") return json(res, 405, { jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed: this server is stateless, use POST." }, id: null }, { Allow: "POST" });
  let body;
  try { body = JSON.parse((await readBody(req, MCP_BODY_MAX)).toString("utf8")); }
  catch (e) { return json(res, e.status || 400, { jsonrpc: "2.0", error: { code: -32700, message: e.status ? e.message : "Parse error" }, id: null }); }
  const server = mcpServerFor(req);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => { transport.close().catch(() => {}); server.close().catch(() => {}); });
  await server.connect(transport);
  await transport.handleRequest(req, res, body);
}

async function handleRenegade(req, res, pathname) {
  const gate = checkAuth(req, { resource: "/renegade" });
  if (!gate.ok) return json(res, gate.status, gate.body, gate.headers);
  const id = pathname.slice("/renegade/devices/".length);
  try {
    if (req.method === "POST" && pathname === "/renegade/pair") {
      const user = header(req, "x-user-id");
      const owner = user?.trim() ? browserIdentity(workspaceUser(user)) : undefined;
      const { link, expiresAt } = renegade.issuePairing({ user: owner });
      return json(res, 200, { link, expiresAt });
    }
    if (req.method === "GET" && pathname === "/renegade/devices") return json(res, 200, { devices: renegade.devices() });
    if (req.method === "DELETE" && pathname.startsWith("/renegade/devices/") && isDeviceId(id)) {
      await renegade.revoke(id);
      return json(res, 200, { revoked: true });
    }
  } catch (error) {
    if (error.status) return json(res, error.status, { error: { message: error.message } });
    throw error;
  }
  return json(res, 404, { error: "Not found" });
}

const httpServer = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, "http://localhost"); } catch (e) { res.writeHead(400).end(); return; }
  try {
    // OAuth discovery, registration, authorize and token routes answer before
    // everything else, without credentials.
    if (await handleAuthHttp(req, res, url)) return;
    if (url.pathname === "/mcp" || url.pathname === "/mcp/") return await handleMcp(req, res);
    if (url.pathname === "/health") {
      const rep = sandboxReport();
      return json(res, rep.refuse ? 503 : 200, { ok: !rep.refuse, version: VERSION, sandbox: rep.refuse ? "unavailable" : rep.mode, layers: rep.layers, network: config.network, languages: Object.keys(localLanguages()), rea: reaAvailable() });
    }
    if (url.pathname.startsWith("/renegade/")) return await handleRenegade(req, res, url.pathname);
    if (await handleWeb(req, res, url)) return;
    if (url.pathname === "/") {
      const body = "Code Runner MCP server " + VERSION + "\nMCP endpoint: " + config.publicUrl + "/mcp (Streamable HTTP, Authorization: Bearer <key>)\n";
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" }).end(body);
      return;
    }
    res.writeHead(404, { "Content-Type": "text/plain" }).end("Not found\n");
  } catch (e) {
    console.error("request failed:", req.method, url.pathname, e && e.message);
    if (!res.headersSent) json(res, 500, { error: "internal error" }); else res.destroy();
  }
});

// Node closes an idle keep-alive connection after 5 s by default. A proxy or
// client that reuses it at that moment loses the request, so stay open longer
// than they do.
httpServer.keepAliveTimeout = 75000;
httpServer.headersTimeout = 80000;

async function main() {
  if (!config.apiKey && !config.allowNoAuth) {
    console.error("MCP_API_KEY is not set. Refusing to start: this server runs code for whoever can reach it.\nSet MCP_API_KEY (a long random string; MCP_PASSWORD is accepted as an alias), or ALLOW_NO_AUTH=1 for a local test.");
    process.exit(1);
  }
  logAuthStatus();
  const rep = await initSandbox();
  console.log("sandbox:", rep.mode, JSON.stringify(rep.layers));
  for (const n of rep.notes || []) console.log("sandbox note:", n);
  console.log("languages:", Object.keys(localLanguages()).join(", "));
  const onRailway = Boolean(process.env.RAILWAY_PUBLIC_DOMAIN);
  renegade = createHubCore({
    token: config.secret, configDir: path.join(config.dataDir, "renegade"), publicUrl: config.publicUrl,
    trustProxy: onRailway, preferRealIp: onRailway, log: console.warn,
  });
  httpServer.on("upgrade", (req, socket, head) => {
    if (req.url !== "/extension") return socket.destroy();
    renegade.handleUpgrade(req, socket, head);
  });
  startScheduler();
  httpServer.listen(config.port, "0.0.0.0", () => {
    console.log("code-runner listening on :" + config.port + "  public " + config.publicUrl);
    console.log("Browser Renegade pairing link: " + renegade.issuePairing().link);
  });
}

let closing = false;
async function shutdown(signal) {
  if (closing) return;
  closing = true;
  console.log(signal + ": saving sessions and stopping");
  stopScheduler();
  httpServer.close();
  // Railway allows a few seconds: save Python sessions, then leave.
  await Promise.race([Promise.all([shutdownRunner().catch(() => {}), shutdownRea().catch(() => {}), renegade?.close()]), new Promise((r) => setTimeout(r, 8000))]);
  process.exit(0);
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("unhandledRejection", (e) => console.error("unhandled rejection:", e && e.stack || e));

main().catch((e) => { console.error(e); process.exit(1); });
