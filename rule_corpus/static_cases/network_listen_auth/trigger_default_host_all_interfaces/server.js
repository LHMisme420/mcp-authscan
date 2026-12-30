import express from "express";

var HTTP_SERVER_CONFIG = {
  defaultHost: "0.0.0.0",
  mcpEndpoint: "/mcp"
};

export function startMcpHttpServer(port) {
  const app = express();
  app.use(express.json());
  app.all(HTTP_SERVER_CONFIG.mcpEndpoint, (_req, res) => res.json({ jsonrpc: "2.0" }));
  const host = process.env.MCP_HTTP_HOST || HTTP_SERVER_CONFIG.defaultHost;
  return app.listen(port, host, () => undefined);
}
