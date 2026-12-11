const crypto = require('crypto');
const fs = require('fs');

const VAULT_FILE = 'secrets.vault.json';

function deriveKey(passphrase, salt) {
  return crypto.scryptSync(passphrase, salt, 32);
}

function loadVault(vaultPath = VAULT_FILE) {
  if (!fs.existsSync(vaultPath)) return {};
  return JSON.parse(fs.readFileSync(vaultPath, 'utf8'));
}

function saveVault(data, vaultPath = VAULT_FILE) {
  fs.writeFileSync(vaultPath, JSON.stringify(data, null, 2), 'utf8');
}

function setSecret(passphrase, name, plaintext, vaultPath = VAULT_FILE) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(passphrase, salt);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const vault = loadVault(vaultPath);
  vault[name] = {
    alg: 'aes-256-gcm',
    salt: salt.toString('hex'),
    iv: iv.toString('hex'),
    tag: authTag.toString('hex'),
    ciphertext: encrypted.toString('hex'),
    updatedAt: new Date().toISOString(),
  };
  saveVault(vault, vaultPath);
}

function getSecret(passphrase, name, vaultPath = VAULT_FILE) {
  const vault = loadVault(vaultPath);
  const entry = vault[name];
  if (!entry) {
    throw new Error(`Secret "${name}" not found in vault.`);
  }

  try {
    const key = deriveKey(passphrase, Buffer.from(entry.salt, 'hex'));
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(entry.iv, 'hex'));
    decipher.setAuthTag(Buffer.from(entry.tag, 'hex'));

    return Buffer.concat([
      decipher.update(Buffer.from(entry.ciphertext, 'hex')),
      decipher.final(),
    ]).toString('utf8');
  } catch {
    throw new Error('Decryption failed: Invalid master passphrase or tampered ciphertext!');
  }
}

function listSecrets(vaultPath = VAULT_FILE) {
  const vault = loadVault(vaultPath);
  const keys = Object.keys(vault);
  if (keys.length === 0) {
    console.log('Vault is empty.');
  } else {
    console.table(keys.map((k) => ({ key: k, algorithm: vault[k].alg, updatedAt: vault[k].updatedAt })));
  }
}

if (require.main === module) {
  const [cmd, passphrase, name, value] = process.argv.slice(2);
  try {
    if (cmd === 'set' && passphrase && name && value) {
      setSecret(passphrase, name, value);
      console.log(`Encrypted and stored "${name}" in ${VAULT_FILE} (AES-256-GCM).`);
    } else if (cmd === 'get' && passphrase && name) {
      const val = getSecret(passphrase, name);
      console.log(`Decrypted "${name}" -> ${val}`);
    } else if (cmd === 'list') {
      listSecrets();
    } else {
      console.log('Usage:');
      console.log('  node vault.js set <masterPassphrase> <KEY_NAME> <SECRET_VALUE>');
      console.log('  node vault.js get <masterPassphrase> <KEY_NAME>');
      console.log('  node vault.js list');
    }
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}

module.exports = { setSecret, getSecret, listSecrets };
