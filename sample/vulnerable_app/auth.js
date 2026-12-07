// A deliberately vulnerable Node module, for scan.py to find.
const crypto = require("crypto");
const { exec } = require("child_process");

function findUser(db, userId) {
  return db.query(`SELECT * FROM users WHERE id = ${userId}`); // SQL injection
}

function runDiagnostics(hostname) {
  exec("ping -c 1 " + hostname, (err, stdout) => stdout); // command injection
}

function hashToken(token) {
  return crypto.createHash("sha1").update(token).digest("hex"); // weak hash
}

function fetchInternal(url) {
  const https = require("https");
  return https.request(url, { rejectUnauthorized: false }); // disables TLS verification
}

function runRule(rule) {
  return eval(rule); // arbitrary code execution
}

module.exports = { findUser, runDiagnostics, hashToken, fetchInternal, runRule };
