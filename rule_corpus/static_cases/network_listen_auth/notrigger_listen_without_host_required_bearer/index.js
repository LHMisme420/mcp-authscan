import express from "express";

const app = express();
const PORT = process.env.PORT || 3001;
app.use(express.json());
app.use((req, res, next) => {
  const match = /^Bearer (.+)$/i.exec(req.headers.authorization ?? "");
  if (!match || !verifyToken(match[1])) {
    return res.status(401).json({ error: "unauthorized" });
  }
  next();
});
app.post("/mcp", (_req, res) => res.json({ jsonrpc: "2.0" }));
app.listen(PORT, () => {
  console.log("bridge listening");
});
