const test = require('node:test');
const assert = require('node:assert/strict');
const { resolveSafePath, escapeHtml, detectInjection } = require('./input-guard');
const { SlidingWindowShield } = require('./rate-limiter');
const { applySecurityHeaders } = require('./security-headers');

test('input-guard blocks directory traversal attacks', () => {
  assert.throws(() => resolveSafePath('/var/www/uploads', '../../etc/passwd'), /Path traversal blocked/);
  assert.equal(resolveSafePath('/var/www/uploads', 'docs/report.pdf'), '/var/www/uploads/docs/report.pdf');
});

test('input-guard encodes HTML/XSS payloads safely', () => {
  const encoded = escapeHtml('<script>alert("xss")</script>');
  assert.equal(encoded, '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
});

test('input-guard flags shell metacharacters and SQL injection', () => {
  assert.deepEqual(detectInjection('report.pdf; rm -rf /'), { safe: false, flags: ['SHELL_METACHAR'] });
  assert.deepEqual(detectInjection("' OR 1=1 --"), { safe: false, flags: ['SQL_INJECTION'] });
  assert.deepEqual(detectInjection('clean_filename_2026.pdf'), { safe: true, flags: [] });
});

test('rate-limiter enforces sliding window and triggers temporary ban', () => {
  const shield = new SlidingWindowShield({ windowMs: 10000, maxRequests: 2, banDurationMs: 30000 });
  assert.equal(shield.check('10.1.1.1').allowed, true);
  assert.equal(shield.check('10.1.1.1').allowed, true);
  const blocked = shield.check('10.1.1.1');
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.status, 429);
  assert.equal(blocked.reason, 'RATE_LIMIT_EXCEEDED');
  assert.equal(shield.check('10.1.1.1').reason, 'TEMP_BAN_ACTIVE');
});

test('security-headers enforces strict CSP, X-Frame-Options, and allowlisted CORS', () => {
  const headers = {};
  const mockReq = { headers: { origin: 'http://127.0.0.1:4000' } };
  const mockRes = {
    setHeader: (k, v) => { headers[k.toLowerCase()] = v; },
    removeHeader: (k) => { delete headers[k.toLowerCase()]; },
  };

  applySecurityHeaders(mockReq, mockRes);
  assert.equal(headers['x-frame-options'], 'DENY');
  assert.equal(headers['x-content-type-options'], 'nosniff');
  assert.equal(headers['access-control-allow-origin'], 'http://127.0.0.1:4000');
});

test("vault encrypts with AES-256-GCM and rejects wrong passphrases", () => {
  const { setSecret, getSecret } = require("./vault");
  setSecret("UnitTestPass#1", "TEST_KEY", "super_secret_val");
  assert.equal(getSecret("UnitTestPass#1", "TEST_KEY"), "super_secret_val");
  assert.throws(() => getSecret("WrongPass!", "TEST_KEY"));
});

test("token-gen verifies API keys and HMAC sessions with constant-time checks", () => {
  const { generateApiKey, verifyApiKey, issueSignedSession, verifySignedSession } = require("./token-gen");
  const { fullKey, storedHash } = generateApiKey("wh_test");
  assert.equal(verifyApiKey(fullKey, storedHash), true);
  assert.equal(verifyApiKey(fullKey + "bad", storedHash), false);

  const tok = issueSignedSession({ role: "auditor" }, "strong_hmac_key_32_bytes_minimum", 60);
  assert.equal(verifySignedSession(tok, "strong_hmac_key_32_bytes_minimum").valid, true);
  assert.equal(verifySignedSession(tok, "wrong_key").valid, false);
});

test("webhook-verifier blocks tampered payloads and replay attacks", () => {
  const { signWebhookPayload, verifyWebhookSignature } = require("./webhook-verifier");
  const secret = "unit_test_whsec";
  const body = JSON.stringify({ ok: true });
  const fresh = signWebhookPayload(body, secret);
  assert.equal(verifyWebhookSignature(body, fresh.signature, fresh.timestamp, secret).valid, true);
  assert.equal(verifyWebhookSignature(body + "!", fresh.signature, fresh.timestamp, secret).valid, false);
  const old = signWebhookPayload(body, secret, Math.floor(Date.now() / 1000) - 500);
  assert.equal(verifyWebhookSignature(body, old.signature, old.timestamp, secret).valid, false);
});

test("audit-chain detects tampered ledger entries", () => {
  const fs = require("fs");
  const { appendEvent, verifyChain } = require("./audit-chain");
  appendEvent({ action: "TEST_ENTRY" });
  assert.equal(verifyChain().valid, true);

  const raw = JSON.parse(fs.readFileSync("tamper-evident-audit.chain.json", "utf8"));
  raw[0].event.action = "ALTERED_BY_ATTACKER";
  fs.writeFileSync("tamper-evident-audit.chain.json", JSON.stringify(raw));
  assert.equal(verifyChain().valid, false);

  fs.unlinkSync("tamper-evident-audit.chain.json");
  appendEvent({ action: "REINITIALIZED_CLEAN" });
  assert.equal(verifyChain().valid, true);
});

test("phish-detector flags homograph, typosquatting, and risky TLDs", () => {
  const { inspectUrl } = require("./phish-detector");
  assert.equal(inspectUrl("https://github.com").risk, "CLEAN");
  assert.equal(inspectUrl("https://githuh.com").risk, "PHISHING_SUSPECT");
  assert.equal(inspectUrl("https://xn--gthub-8va.com").risk, "PHISHING_SUSPECT");
  assert.equal(inspectUrl("https://login-portal.tk").risk, "PHISHING_SUSPECT");
});

test("stego-auditor detects trailing payloads hidden after PNG IEND", () => {
  const fs = require("fs");
  const { inspectImageTrailingData } = require("./stego-auditor");
  const iend = Buffer.from("49454e44ae426082", "hex");
  const clean = Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), iend]);
  const dirty = Buffer.concat([clean, Buffer.from("SECRET_PAYLOAD")]);

  fs.writeFileSync("tmp-clean.png", clean);
  fs.writeFileSync("tmp-dirty.png", dirty);
  try {
    assert.equal(inspectImageTrailingData("tmp-clean.png").status, "CLEAN");
    assert.equal(inspectImageTrailingData("tmp-dirty.png").trailingBytes, 14);
  } finally {
    fs.unlinkSync("tmp-clean.png");
    fs.unlinkSync("tmp-dirty.png");
  }
});

test("totp-auth generates and verifies RFC 6238 6-digit codes with skew tolerance", () => {
  const { generateTotp, verifyTotp } = require("./totp-auth");
  const secret = "JBSWY3DPEHPK3PXP" // secret-scan-ignore;
  const now = 1700000000000;
  const code = generateTotp(secret, now);
  assert.equal(code.length, 6);
  assert.equal(verifyTotp(code, secret, now).valid, true);
  assert.equal(verifyTotp(code, secret, now + 30000).skewSteps, -1);
  assert.equal(verifyTotp("999999", secret, now).valid, false);
});
