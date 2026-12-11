const { execSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const { encryptFile, decryptFile } = require('./file-cipher');

const passphrase = process.argv[2] || 'BackupVault#2026';
const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
const tarFile = `whitehat-suite-${stamp}.tar.gz`;
const encFile = `${tarFile}.enc`;

// 1. Create compressed tarball of all source modules, SVG badge & docs
execSync(`tar -czf "${tarFile}" *.js README.md security-badge.svg .gitignore`);
const rawHash = crypto.createHash('sha256').update(fs.readFileSync(tarFile)).digest('hex');

// 2. Encrypt tarball with AES-256-GCM via file-cipher.js
encryptFile(tarFile, encFile, passphrase);
fs.unlinkSync(tarFile); // Remove unencrypted intermediate archive

// 3. Verify encrypted backup can decrypt cleanly and matches original SHA-256
const verifyTar = `verify-${tarFile}`;
decryptFile(encFile, verifyTar, passphrase);
const verifiedHash = crypto.createHash('sha256').update(fs.readFileSync(verifyTar)).digest('hex');
fs.unlinkSync(verifyTar);

console.table([
  {
    archive: encFile,
    sizeKB: (fs.statSync(encFile).size / 1024).toFixed(1) + ' KB',
    sha256Match: rawHash === verifiedHash ? 'VERIFIED' : 'MISMATCH',
    hashPrefix: verifiedHash.slice(0, 16) + '...',
  },
]);
