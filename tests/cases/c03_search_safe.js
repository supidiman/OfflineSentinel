const express = require("express");
const db = require("./db");
const app = express();

app.get("/search", async (req, res) => {
  const q = String(req.query.q || "").slice(0, 100);
  const rows = await db.query("SELECT id, name FROM products WHERE name LIKE ?", [`%${q}%`]);
  res.json(rows);
});

function showResult(name) {
  document.getElementById("result").textContent = name;
}
