const crypto = require('crypto');

const WEAK_SECRETS = ['secret', 'password', '123456', 'admin', 'jwt_secret', 'changeme', 'supersecret', 'dev'];

function base64UrlDecode(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(str.length / 4) * 4, '=');
  return Buffer.from(padded, 'base64').toString('utf8');
}

function signHs256(data, secret) {
  return crypto
    .createHmac('sha256', secret)
    .update(data)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function auditJwt(token) {
  const parts = token.split('.');
  if (parts.length !== 3) {
    console.error('Invalid JWT format (expected 3 dot-separated segments).');
    process.exit(1);
  }

  const header = JSON.parse(base64UrlDecode(parts[0]));
  const payload = JSON.parse(base64UrlDecode(parts[1]));
  const signature = parts[2];
  const findings = [];

  console.log('Decoded Header :', header);
  console.log('Decoded Payload:', payload, '\n');

  // 1. Check for 'none' algorithm bypass
  if (!header.alg || header.alg.toLowerCase() === 'none') {
    findings.push({ check: 'Algorithm', severity: 'CRITICAL', details: 'Unsigned JWT ("alg": "none") allows trivial forgery' });
  }

  // 2. Check for missing or expired 'exp' claim
  if (!payload.exp) {
    findings.push({ check: 'Expiration (exp)', severity: 'MEDIUM', details: 'Token never expires (missing exp claim)' });
  } else if (payload.exp * 1000 < Date.now()) {
    findings.push({ check: 'Expiration (exp)', severity: 'INFO', details: `Token expired at ${new Date(payload.exp * 1000).toISOString()}` });
  }

  // 3. Dictionary check for weak HS256 signing secrets
  if (header.alg === 'HS256') {
    const signingInput = `${parts[0]}.${parts[1]}`;
    for (const candidate of WEAK_SECRETS) {
      if (signHs256(signingInput, candidate) === signature) {
        findings.push({
          check: 'Weak Signing Secret',
          severity: 'CRITICAL',
          details: `HS256 signature cracked with weak secret: "${candidate}"`,
        });
        break;
      }
    }
  }

  // 4. Flag sensitive fields stored in plaintext Base64 payload
  const sensitiveKeys = Object.keys(payload).filter((k) => /pass|secret|ssn|key|token/i.test(k));
  if (sensitiveKeys.length > 0) {
    findings.push({
      check: 'Plaintext Sensitive Claims',
      severity: 'HIGH',
      details: `JWT payloads are Base64-encoded, not encrypted! Exposed keys: ${sensitiveKeys.join(', ')}`,
    });
  }

  if (findings.length === 0) {
    console.log('Clean! No obvious JWT configuration or weak-secret flaws detected.');
  } else {
    console.table(findings);
  }
}

// Default sample token signed with weak secret "secret" and missing "exp"
const sampleToken =
  process.argv[2] ||
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOjQyLCJyb2xlIjoiYWRtaW4iLCJhcGlLZXkiOiJza190ZXN0XzEyMzQ1In0.3t3rA9S_n3c8J_yK0z6Q9w2M4x7V1b5N8p0L2q4R6t8';

// Generate a real signed weak token dynamically if no CLI arg is passed
if (!process.argv[2]) {
  const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify({ userId: 42, role: 'admin', apiKey: 'sk_live_998877' })).toString('base64url');
  const sig = signHs256(`${h}.${p}`, 'secret');
  auditJwt(`${h}.${p}.${sig}`);
} else {
  auditJwt(sampleToken);
}
