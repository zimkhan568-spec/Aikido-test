// src/password-reset.js
// =====================================================================
// VULNERABILITY #2 — IDOR in the password reset flow
// =====================================================================
//
// Vuln classes:
//   CWE-639  Authorization Bypass Through User-Controlled Key (IDOR)
//   CWE-284  Improper Access Control
//   OWASP    A01:2021 Broken Access Control
//
// Attack (as reproduced in a bug bounty):
//   1. Attacker requests a password reset for their OWN account and gets a
//      link like /reset/1 (or a token) that opens the "set new password" UI.
//   2. Attacker fills the form and submits. In Burp they intercept the POST.
//   3. The submit body carries a `userId` (or the URL carries the id). The
//      attacker changes it from 1 -> 2 and forwards it.
//   4. Server sets the new password for user 2 (the victim), because it
//      never checks that the reset token belongs to that user, nor that the
//      session performing the reset owns that account.
//
// Root causes:
//   (a) The target user id comes straight from client-controlled input.
//   (b) The reset token is validated for existence only, not ownership —
//       it is never tied to a specific user id.
//   (c) No session/authorization check links the actor to the target row.

const express = require("express");
const { resetTokens, findUserById } = require("./db");

const router = express.Router();

// Step 1: user asks for a reset link. (Token is created but, per root cause
// (b), it is NOT associated with the requesting user's id.)
router.post("/password-reset/request", (req, res) => {
  const token = Math.random().toString(36).slice(2);
  resetTokens[token] = { createdAt: Date.now() }; // <-- no userId stored
  // In real life this would be emailed. Returned here for lab convenience.
  res.json({ resetLink: `/password-reset/confirm?token=${token}` });
});

// Step 2: the form that collects the new password.
router.get("/password-reset/confirm", (req, res) => {
  const { token } = req.query;
  res.send(`
    <form method="POST" action="/password-reset/submit">
      <input type="hidden" name="token"  value="${token || ""}" />
      <!-- VULN (a): the target user id is rendered into the form and is
           fully attacker-controllable when the POST is intercepted. -->
      <input type="hidden" name="userId" value="${req.query.userId || ""}" />
      <input name="newPassword" type="password" placeholder="New password" />
      <button type="submit">Set password</button>
    </form>
  `);
});

// Step 3: apply the new password. This is where the IDOR bites.
router.post("/password-reset/submit", (req, res) => {
  const { token, userId, newPassword } = req.body;

  // VULN (b): token is only checked for existence, never matched to a user.
  if (!resetTokens[token]) {
    return res.status(400).json({ error: "Invalid or expired token" });
  }

  // VULN (a)+(c): the id to update is taken from the request body with no
  // check that this token was issued for `userId`, and no session check that
  // the caller owns `userId`. Change userId in Burp -> reset anyone's pw.
  const target = findUserById(userId);
  if (!target) {
    return res.status(404).json({ error: "User not found" });
  }

  target.password = newPassword;
  delete resetTokens[token];

  return res.json({
    message: "Password updated",
    updatedUser: { id: target.id, email: target.email },
  });
});

module.exports = router;
