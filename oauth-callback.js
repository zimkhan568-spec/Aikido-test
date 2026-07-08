// src/oauth-callback.js
// =====================================================================
// VULNERABILITY #1 — OAuth Account Takeover via unverified email binding
// =====================================================================
//
// Vuln classes:
//   CWE-287  Improper Authentication
//   CWE-346  Origin Validation Error
//   CWE-290  Authentication Bypass by Spoofing
//   OWASP    A07:2021 Identification & Authentication Failures
//
// Attack (as reproduced in a bug bounty):
//   1. Attacker starts "Login with Google".
//   2. In Burp, attacker tampers the authorize request and drops `email`
//      from the requested scope, leaving only scope=profile. Google then
//      returns a profile WITHOUT an email claim.
//   3. Because no email came back, this vulnerable server falls back to
//      asking the user to type an email — and BINDS whatever they type to
//      the OAuth identity with no ownership proof.
//   4. Attacker types the VICTIM's email. The server links the attacker's
//      Google identity to the victim's existing account (or creates an
//      account claiming the victim's email) and logs the attacker in.
//
// Why it's exploitable — three independent mistakes, any one is enough:
//   (a) The `email_verified` claim is never checked.
//   (b) Account *linking* is done purely on email string match, with no
//       proof the caller controls that mailbox.
//   (c) A missing-email path silently trusts user-supplied email input.

const express = require("express");
const jwt = require("jsonwebtoken");
const { findUserByEmail, createUser, findUserById } = require("./db");

const router = express.Router();

// VULN: hardcoded secret — secrets scanners (incl. Aikido) should flag this.
const SESSION_SIGNING_SECRET = "dev-super-secret-do-not-use-1234567890";

// This stands in for the real Google token exchange. In the lab we accept
// the decoded id_token payload straight off the request so you can replay
// the "email removed from scope" case without a live Google app.
function fakeExchangeCodeForProfile(req) {
  // Simulates the id_token / userinfo payload Google would return.
  // When the attacker strips `email` from scope, these come back undefined.
  return {
    sub: req.query.sub || req.body.sub,          // Google account id
    email: req.query.email || req.body.email,    // MAY be absent (attack)
    email_verified: req.query.email_verified,    // <-- never checked below
    name: req.query.name || "OAuth User",
  };
}

router.get("/auth/google/callback", (req, res) => {
  const profile = fakeExchangeCodeForProfile(req);

  // VULN (c): No email in the token? Instead of failing closed, we hand the
  // attacker a form to type ANY email and keep the same OAuth session.
  if (!profile.email) {
    return res.send(`
      <form method="POST" action="/auth/google/bind-email">
        <input type="hidden" name="sub" value="${profile.sub || ""}" />
        <input name="email" placeholder="Confirm your email" />
        <button type="submit">Continue</button>
      </form>
    `);
  }

  // Normal path — but still broken:
  return linkAndLogin(res, profile.sub, profile.email);
});

router.post("/auth/google/bind-email", (req, res) => {
  const { sub, email } = req.body;
  // VULN (c): attacker-supplied email is trusted with zero verification.
  return linkAndLogin(res, sub, email);
});

function linkAndLogin(res, sub, email) {
  // VULN (a): `email_verified` is never consulted anywhere.
  // VULN (b): account linking is done by matching the email string only.
  //           If a victim account already owns this email, the attacker's
  //           Google `sub` gets attached to it — full takeover.
  let user = findUserByEmail(email);

  if (user) {
    // Attach attacker's OAuth identity to the victim's existing account.
    user.provider = "google";
    user.providerSub = sub;
  } else {
    user = createUser({ email, provider: "google", providerSub: sub });
  }

  // Issue a session for the (possibly victim's) account.
  const token = jwt.sign({ uid: user.id, email: user.email }, SESSION_SIGNING_SECRET);
  return res.json({
    message: "Logged in",
    account: { id: user.id, email: user.email },
    session: token,
  });
}

module.exports = router;
