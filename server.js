// server.js
// Wires the vulnerable modules into one Express app.
// WARNING: intentionally insecure. Local scanner-testing only. Never deploy.

const express = require("express");
const session = require("express-session");

const oauthCallback = require("./src/oauth-callback");
const passwordReset = require("./src/password-reset");
const sqlInjection = require("./src/sql-injection");

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// VULN: weak, hardcoded session secret (secrets/config scanners flag this).
app.use(session({
  secret: "keyboard-cat-hardcoded",
  resave: false,
  saveUninitialized: true,
  cookie: { httpOnly: false, secure: false }, // insecure cookie flags too
}));

app.use(oauthCallback);
app.use(passwordReset);
app.use(sqlInjection);

app.get("/", (_req, res) => res.send("Aikido vuln-lab up. See README.md."));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`vuln-lab listening on :${PORT}`));
