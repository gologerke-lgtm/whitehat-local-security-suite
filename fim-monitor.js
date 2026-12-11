const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const BASELINE_FILE = 'fim-baseline.json';
const IGNORE_DIRS = new Set(['node_modules', '.git', '.venv', 'venv', 'dist', 'build', 'release']);

function hashFile(filePath) {
  const buffer = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function walkFiles(dirPath, map = {}) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) walkFiles(fullPath, map);
    } else if (entry.isFile() && entry.name !== BASELINE_FILE && entry.name !== 'security-report.md') {
      const rel = path.relative(process.cwd(), fullPath);
      map[rel] = hashFile(fullPath);
    }
  }
  return map;
}

const mode = process.argv[2] || 'verify';
const targetDir = process.argv[3] || process.cwd();

if (mode === 'init') {
  const hashes = walkFiles(targetDir);
  fs.writeFileSync(BASELINE_FILE, JSON.stringify(hashes, null, 2), 'utf8');
  console.log(`Baseline created! Tracked ${Object.keys(hashes).length} files in ${BASELINE_FILE}`);
} else if (mode === 'verify') {
  if (!fs.existsSync(BASELINE_FILE)) {
    console.error('No baseline found. Run: node fim-monitor.js init');
    process.exit(1);
  }
  const baseline = JSON.parse(fs.readFileSync(BASELINE_FILE, 'utf8'));
  const current = walkFiles(targetDir);
  const changes = [];

  for (const [file, oldHash] of Object.entries(baseline)) {
    if (!current[file]) {
      changes.push({ file, status: 'DELETED', hash: 'MISSING' });
    } else if (current[file] !== oldHash) {
      changes.push({ file, status: 'MODIFIED', hash: current[file].slice(0, 16) + '...' });
    }
  }

  for (const [file, newHash] of Object.entries(current)) {
    if (!baseline[file]) {
      changes.push({ file, status: 'NEW_UNTRACKED', hash: newHash.slice(0, 16) + '...' });
    }
  }

  if (changes.length === 0) {
    console.log('INTEGRITY VERIFIED: Zero unauthorized file changes detected.');
  } else {
    console.log('ALERT: File integrity changes detected!\n');
    console.table(changes);
  }
}
