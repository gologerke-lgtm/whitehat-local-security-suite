const crypto = require('crypto');

const COMMON_PASSWORDS = new Set([
  '123456', 'password', '123456789', 'qwerty', 'admin', 'letmein', 'welcome', 'password123', 'iloveyou', 'changeme'
]);

function evaluatePassword(pw) {
  let charset = 0;
  if (/[a-z]/.test(pw)) charset += 26;
  if (/[A-Z]/.test(pw)) charset += 26;
  if (/[0-9]/.test(pw)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) charset += 32;

  const entropyBits = pw.length * (charset > 0 ? Math.log2(charset) : 0);
  const isCommon = COMMON_PASSWORDS.has(pw.toLowerCase());

  let rating = 'STRONG';
  if (isCommon || entropyBits < 40) rating = 'CRITICAL (Trivial to crack)';
  else if (entropyBits < 60) rating = 'WEAK (< 60 bits entropy)';
  else if (entropyBits < 80) rating = 'MODERATE';

  return {
    sample: pw.slice(0, 3) + '***' + ` (len ${pw.length})`,
    entropyBits: entropyBits.toFixed(1),
    commonMatch: isCommon ? 'YES' : 'NO',
    rating,
  };
}

function demonstrateScryptHash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derivedKey.slice(0, 32)}...`;
}

const samples = process.argv.slice(2).length > 0
  ? process.argv.slice(2)
  : ['password123', 'Summer2026!', 'Nairobi#K9$SecureVault2026'];

console.log('Auditing password entropy & defensive hashing posture:\n');
console.table(samples.map(evaluatePassword));
console.log('Recommended Salted Scrypt Storage Format:', demonstrateScryptHash(samples[samples.length - 1]));
