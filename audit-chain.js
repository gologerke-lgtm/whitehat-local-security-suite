const crypto = require('crypto');
const fs = require('fs');

const CHAIN_FILE = 'tamper-evident-audit.chain.json';
const GENESIS_HASH = '0'.repeat(64);

function computeBlockHash(index, timestamp, event, prevHash) {
  return crypto
    .createHash('sha256')
    .update(`${index}|${timestamp}|${JSON.stringify(event)}|${prevHash}`)
    .digest('hex');
}

function loadChain() {
  if (!fs.existsSync(CHAIN_FILE)) return [];
  return JSON.parse(fs.readFileSync(CHAIN_FILE, 'utf8'));
}

function appendEvent(event) {
  const chain = loadChain();
  const index = chain.length;
  const prevHash = index === 0 ? GENESIS_HASH : chain[index - 1].hash;
  const timestamp = new Date().toISOString();
  const hash = computeBlockHash(index, timestamp, event, prevHash);

  const block = { index, timestamp, event, prevHash, hash };
  chain.push(block);
  fs.writeFileSync(CHAIN_FILE, JSON.stringify(chain, null, 2), 'utf8');
  return block;
}

function verifyChain() {
  const chain = loadChain();
  if (chain.length === 0) {
    return { valid: true, blocks: 0, message: 'Chain is empty.' };
  }

  for (let i = 0; i < chain.length; i++) {
    const b = chain[i];
    const expectedPrev = i === 0 ? GENESIS_HASH : chain[i - 1].hash;
    if (b.prevHash !== expectedPrev) {
      return { valid: false, brokenAt: i, reason: 'PREV_HASH_LINK_BROKEN' };
    }
    const recalculated = computeBlockHash(b.index, b.timestamp, b.event, b.prevHash);
    if (b.hash !== recalculated) {
      return { valid: false, brokenAt: i, reason: 'BLOCK_DATA_TAMPERED' };
    }
  }

  return { valid: true, blocks: chain.length, headHash: chain[chain.length - 1].hash.slice(0, 16) + '...' };
}

if (require.main === module) {
  appendEvent({ actor: 'compliance-auditor', action: 'SCORE_VERIFIED', score: '100%' });
  appendEvent({ actor: 'incident-responder', action: 'IP_QUARANTINED', ip: '185.220.101.4' });
  appendEvent({ actor: 'fim-monitor', action: 'BASELINE_SEALED', modules: 33 });

  console.log('Tamper-Evident Audit Ledger Status:\n');
  console.table([verifyChain()]);
}

module.exports = { appendEvent, verifyChain };
