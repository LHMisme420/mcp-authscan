import express from "express";

var HTTP_SERVER_CONFIG = {
  defaultHost: "0.0.0.0",
  mcpEndpoint: "/mcp"
};

function requireBearer(req, res, next) {
  const match = /^Bearer (.+)$/i.exec(req.headers.authorization ?? "");
  if (!match || !verifyToken(match[1])) {
    res.status(401).header("WWW-Authenticate", "Bearer").json({ error: "Unauthorized" });
    return;
  }
  next();
}

declare function verifyToken(token: string): boolean;

export function startMcpHttpServer(port) {
  const app = express();
  app.use(express.json());
  app.use(HTTP_SERVER_CONFIG.mcpEndpoint, requireBearer);
  app.all(HTTP_SERVER_CONFIG.mcpEndpoint, (_req, res) => res.json({ jsonrpc: "2.0" }));
  const host = process.env.MCP_HTTP_HOST || HTTP_SERVER_CONFIG.defaultHost;
  return app.listen(port, host, () => undefined);
}
