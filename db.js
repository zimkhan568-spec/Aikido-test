// src/db.js
// Simple in-memory "database" so the lab runs without external infra.
// In a real repo you'd back this with Postgres/MySQL — the vulnerabilities
// live in the application logic, not the storage layer.

const users = [
  { id: 1, email: "alice@corp.example", password: "alice-pass-1", provider: null, providerSub: null },
  { id: 2, email: "bob@corp.example",   password: "bob-pass-2",   provider: null, providerSub: null },
  { id: 3, email: "carol@corp.example", password: "carol-pass-3", provider: null, providerSub: null },
];

// Reset tokens are stored globally and — critically — NOT bound to a user.
// This is one of the root causes of the IDOR demonstrated in password-reset.js.
const resetTokens = {}; // token -> { createdAt }

function findUserById(id) {
  return users.find(u => String(u.id) === String(id));
}

function findUserByEmail(email) {
  return users.find(u => u.email.toLowerCase() === String(email).toLowerCase());
}

function createUser({ email, provider, providerSub }) {
  const id = users.length ? Math.max(...users.map(u => u.id)) + 1 : 1;
  const user = { id, email, password: null, provider, providerSub };
  users.push(user);
  return user;
}

module.exports = { users, resetTokens, findUserById, findUserByEmail, createUser };
