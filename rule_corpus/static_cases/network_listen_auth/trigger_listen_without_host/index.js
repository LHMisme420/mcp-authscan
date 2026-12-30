import express from "express";

const app = express();
const PORT = process.env.PORT || 3001;
app.use(express.json());
app.post("/mcp", (_req, res) => res.json({ jsonrpc: "2.0" }));
app.listen(PORT, () => {
  console.log("bridge listening");
});
