import express from "express";

export function startServer(port?: number, host?: string, middlewares?: unknown[]) {
  const app = express();
  if (middlewares) {
    middlewares.forEach((middleware) => app.use(middleware as never));
  }
  app.post("/mcp", (_req, res) => res.json({ jsonrpc: "2.0" }));
  const HOST = host || '127.0.0.1';
  const PORT = Number(port || 8080);
  return app.listen(PORT, HOST, () => undefined);
}
