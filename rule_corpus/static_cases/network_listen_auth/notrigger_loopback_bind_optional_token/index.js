import express from "express";

const BIND_HOST = process.env.MCP_BIND_HOST || "127.0.0.1";
const MCP_TOKEN = process.env.MCP_AUTH_TOKEN || "";
const app = express();
const PORT = process.env.PORT || 3001;
app.use(express.json());
app.use((req, res, next) => {
  if (!MCP_TOKEN) {
    return next();
  }
  if ((req.get("authorization") || "") !== `Bearer ${MCP_TOKEN}`) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
});
app.post("/mcp", (_req, res) => res.json({ jsonrpc: "2.0" }));
const isPublic = BIND_HOST !== "127.0.0.1" && BIND_HOST !== "localhost";
if (isPublic && !process.env.MCP_AUTH_TOKEN) {
  throw new Error("refusing to bind a public interface without MCP_AUTH_TOKEN");
}
app.listen(PORT, BIND_HOST, () => {
  console.log("bridge listening");
});
