const crypto = require('crypto');

function generateApiKey(prefix = 'wh_live') {
  const rawSecret = crypto.randomBytes(24).toString('base64url');
  const fullKey = `${prefix}_${rawSecret}`;
  const storedHash = crypto.createHash('sha256').update(fullKey).digest('hex');
  return { fullKey, storedHash };
}

function verifyApiKey(candidateKey, storedHashHex) {
  const candidateBuf = crypto.createHash('sha256').update(String(candidateKey)).digest();
  const storedBuf = Buffer.from(storedHashHex, 'hex');
  if (candidateBuf.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(candidateBuf, storedBuf);
}

function issueSignedSession(payload, signingSecret, ttlSeconds = 3600) {
  const body = { ...payload, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + ttlSeconds };
  const encoded = Buffer.from(JSON.stringify(body)).toString('base64url');
  const sig = crypto.createHmac('sha256', signingSecret).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySignedSession(token, signingSecret) {
  const [encoded, sig] = String(token).split('.');
  if (!encoded || !sig) return { valid: false, reason: 'MALFORMED_TOKEN' };

  const expectedSig = crypto.createHmac('sha256', signingSecret).update(encoded).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }

  const data = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  if (data.exp * 1000 < Date.now()) {
    return { valid: false, reason: 'EXPIRED' };
  }
  return { valid: true, data };
}

if (require.main === module) {
  const { fullKey, storedHash } = generateApiKey();
  const masterSecret = crypto.randomBytes(32).toString('hex');
  const sessionToken = issueSignedSession({ user: 'admin', role: 'soc-analyst' }, masterSecret, 900);

  console.log('Generated Cryptographic API Key & Constant-Time Verification:\n');
  console.table([
    { artifact: 'API Key (Show Once)', value: fullKey },
    { artifact: 'DB Stored SHA-256 Hash', value: storedHash },
    { artifact: 'Valid Key Check', value: String(verifyApiKey(fullKey, storedHash)) },
    { artifact: 'Tampered Key Check', value: String(verifyApiKey(fullKey + 'x', storedHash)) },
    { artifact: 'HMAC Session Token', value: sessionToken.slice(0, 48) + '...' },
    { artifact: 'Session Verify Result', value: JSON.stringify(verifySignedSession(sessionToken, masterSecret)) },
  ]);
}

module.exports = { generateApiKey, verifyApiKey, issueSignedSession, verifySignedSession };
