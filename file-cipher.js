const crypto = require('crypto');
const fs = require('fs');

const MAGIC = Buffer.from('WHENC01');

function encryptFile(inputPath, outputPath, passphrase) {
  const plaintext = fs.readFileSync(inputPath);
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(passphrase, salt, 32);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const packed = Buffer.concat([MAGIC, salt, iv, tag, ciphertext]);
  fs.writeFileSync(outputPath, packed);
  console.log(`Encrypted ${inputPath} -> ${outputPath} (${packed.length} bytes, AES-256-GCM)`);
}

function decryptFile(inputPath, outputPath, passphrase) {
  const packed = fs.readFileSync(inputPath);
  if (packed.length < 51 || !packed.subarray(0, 7).equals(MAGIC)) {
    throw new Error('Invalid or corrupted .enc file header.');
  }

  const salt = packed.subarray(7, 23);
  const iv = packed.subarray(23, 35);
  const tag = packed.subarray(35, 51);
  const ciphertext = packed.subarray(51);

  try {
    const key = crypto.scryptSync(passphrase, salt, 32);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    fs.writeFileSync(outputPath, plaintext);
    console.log(`Decrypted ${inputPath} -> ${outputPath} (${plaintext.length} bytes verified)`);
  } catch {
    throw new Error('Authentication failed: Wrong passphrase or tampered file!');
  }
}

if (require.main === module) {
  const [mode, inFile, outFile, pass] = process.argv.slice(2);
  try {
    if (mode === 'encrypt' && inFile && outFile && pass) {
      encryptFile(inFile, outFile, pass);
    } else if (mode === 'decrypt' && inFile && outFile && pass) {
      decryptFile(inFile, outFile, pass);
    } else {
      console.log('Usage:');
      console.log('  node file-cipher.js encrypt <inputFile> <output.enc> <passphrase>');
      console.log('  node file-cipher.js decrypt <input.enc> <outputFile> <passphrase>');
    }
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}

module.exports = { encryptFile, decryptFile };
