const crypto = require('crypto');
const fs = require('fs');

const VAULT_FILE = 'secrets.vault.json';

function deriveKey(passphrase, salt) {
  return crypto.scryptSync(passphrase, salt, 32);
}

function loadVault() {
  if (!fs.existsSync(VAULT_FILE)) return {};
  return JSON.parse(fs.readFileSync(VAULT_FILE, 'utf8'));
}

function saveVault(data) {
  fs.writeFileSync(VAULT_FILE, JSON.stringify(data, null, 2), 'utf8');
}

function setSecret(passphrase, name, plaintext) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(passphrase, salt);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const vault = loadVault();
  vault[name] = {
    alg: 'aes-256-gcm',
    salt: salt.toString('hex'),
    iv: iv.toString('hex'),
    tag: authTag.toString('hex'),
    ciphertext: encrypted.toString('hex'),
    updatedAt: new Date().toISOString(),
  };
  saveVault(vault);
  console.log(`Encrypted and stored "${name}" in ${VAULT_FILE} (AES-256-GCM).`);
}

function getSecret(passphrase, name) {
  const vault = loadVault();
  const entry = vault[name];
  if (!entry) {
    console.error(`Secret "${name}" not found in vault.`);
    process.exit(1);
  }

  try {
    const key = deriveKey(passphrase, Buffer.from(entry.salt, 'hex'));
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(entry.iv, 'hex'));
    decipher.setAuthTag(Buffer.from(entry.tag, 'hex'));

    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(entry.ciphertext, 'hex')),
      decipher.final(),
    ]).toString('utf8');

    console.log(`Decrypted "${name}" -> ${decrypted}`);
    return decrypted;
  } catch {
    console.error('Decryption failed: Invalid master passphrase or tampered ciphertext!');
    process.exit(1);
  }
}

function listSecrets() {
  const vault = loadVault();
  const keys = Object.keys(vault);
  if (keys.length === 0) {
    console.log('Vault is empty.');
  } else {
    console.table(keys.map((k) => ({ key: k, algorithm: vault[k].alg, updatedAt: vault[k].updatedAt })));
  }
}

const [cmd, passphrase, name, value] = process.argv.slice(2);

if (cmd === 'set' && passphrase && name && value) {
  setSecret(passphrase, name, value);
} else if (cmd === 'get' && passphrase && name) {
  getSecret(passphrase, name);
} else if (cmd === 'list') {
  listSecrets();
} else {
  console.log('Usage:');
  console.log('  node vault.js set <masterPassphrase> <KEY_NAME> <SECRET_VALUE>');
  console.log('  node vault.js get <masterPassphrase> <KEY_NAME>');
  console.log('  node vault.js list');
}
