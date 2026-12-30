import express from "express";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

var HTTP_SERVER_CONFIG = {
  defaultHost: "127.0.0.1",
  mcpEndpoint: "/mcp"
};

function resolveAuthToken() {
  const configured = process.env.MCP_HTTP_AUTH_TOKEN?.trim();
  if (configured) {
    return configured;
  }
  return randomBytes(32).toString("hex");
}

function createAuthMiddleware(token) {
  const expected = createHash("sha256").update(token).digest();
  return (req, res, next) => {
    const match = /^Bearer (.+)$/i.exec(req.headers.authorization ?? "");
    if (!match || !timingSafeEqual(createHash("sha256").update(match[1]).digest(), expected)) {
      res.status(401).header("WWW-Authenticate", "Bearer").json({ error: "Unauthorized" });
      return;
    }
    next();
  };
}

export function startMcpHttpServer(port) {
  const app = express();
  app.use(express.json());
  app.use(HTTP_SERVER_CONFIG.mcpEndpoint, createAuthMiddleware(resolveAuthToken()));
  app.all(HTTP_SERVER_CONFIG.mcpEndpoint, (_req, res) => res.json({ jsonrpc: "2.0" }));
  const host = process.env.MCP_HTTP_HOST || HTTP_SERVER_CONFIG.defaultHost;
  return app.listen(port, host, () => undefined);
}
