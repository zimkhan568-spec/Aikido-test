// src/sql-injection.js
// =====================================================================
// BASELINE VULNERABILITY — SQL Injection (for scanner sanity check)
// =====================================================================
//
// Vuln classes:
//   CWE-89   SQL Injection
//   OWASP    A03:2021 Injection
//
// The two logic bugs above (ATO, IDOR) are business-logic flaws that
// pure SAST engines frequently MISS. This classic string-concatenation
// SQLi, by contrast, is something essentially every SAST tool catches.
// Include it so that if Aikido flags nothing at all, you know the scan
// setup itself is broken rather than the tool "missing" hard bugs.

const express = require("express");
const sqlite3 = require("sqlite3");

const router = express.Router();
const db = new sqlite3.Database(":memory:");

router.get("/search", (req, res) => {
  const q = req.query.q;

  // VULN: user input concatenated directly into the SQL string.
  // e.g. /search?q=' OR '1'='1
  const sql = "SELECT id, email FROM users WHERE email LIKE '%" + q + "%'";

  db.all(sql, (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

module.exports = router;
