const crypto = require('crypto');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' // secret-scan-ignore;

function base32Decode(str) {
  const clean = str.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = '';
  for (const char of clean) {
    const val = BASE32_ALPHABET.indexOf(char);
    if (val === -1) throw new Error(`Invalid Base32 character: ${char}`);
    bits += val.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function generateTotp(base32Secret, timestampMs = Date.now(), stepSec = 30, digits = 6) {
  const key = base32Decode(base32Secret);
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  return String(binary % 10 ** digits).padStart(digits, '0');
}

function verifyTotp(token, base32Secret, timestampMs = Date.now(), windowSteps = 1) {
  const cleanToken = String(token).trim();
  for (let offset = -windowSteps; offset <= windowSteps; offset++) {
    const candidate = generateTotp(base32Secret, timestampMs + offset * 30000);
    if (candidate.length === cleanToken.length && crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(cleanToken))) {
      return { valid: true, skewSteps: offset };
    }
  }
  return { valid: false, skewSteps: null };
}

if (require.main === module) {
  const demoSecret = 'JBSWY3DPEHPK3PXP' // secret-scan-ignore;
  const currentCode = generateTotp(demoSecret);
  const prevCode = generateTotp(demoSecret, Date.now() - 30000);

  console.log('Testing RFC 6238 TOTP Two-Factor Authentication Engine:\n');
  console.table([
    { check: 'Current 6-Digit Code', code: currentCode, ...verifyTotp(currentCode, demoSecret) },
    { check: 'Previous Window (-30s Skew)', code: prevCode, ...verifyTotp(prevCode, demoSecret) },
    { check: 'Invalid Forged Code', code: '000000', ...verifyTotp('000000', demoSecret) },
  ]);
}

module.exports = { generateTotp, verifyTotp };
