const express = require("express");
const { exec } = require("child_process");
const app = express();

app.get("/convert", (req, res) => {
  const file = req.query.file;
  exec(`convert uploads/${file} -resize 200x200 thumbs/${file}`, (err) => {
    res.send(err ? "error" : "ok");
  });
});
