const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const WATCH_DIRS = [process.cwd(), path.resolve(process.env.HOME, 'projects')];
const ALERT_LOG = 'realtime-alerts.log';
const BASELINE_FILE = 'fim-baseline.json';

const baseline = fs.existsSync(BASELINE_FILE)
  ? JSON.parse(fs.readFileSync(BASELINE_FILE, 'utf8'))
  : {};

function logAlert(severity, target, message) {
  const entry = `[${new Date().toISOString()}] [${severity}] ${target} -> ${message}`;
  console.log(entry);
  fs.appendFileSync(ALERT_LOG, entry + '\n', 'utf8');
}

function hashFile(filePath) {
  try {
    return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
  } catch {
    return null;
  }
}

for (const dir of WATCH_DIRS) {
  if (!fs.existsSync(dir)) continue;

  fs.watch(dir, { recursive: true }, (eventType, filename) => {
    if (!filename) return;
    if (filename.includes('node_modules') || filename.includes('.venv') || filename.endsWith('.log')) return;

    const fullPath = path.join(dir, filename);
    const relLocal = path.relative(process.cwd(), fullPath);

    // 1. Alert on .env or .git/hooks modifications
    if (path.basename(filename) === '.env' || filename.includes('.git/hooks')) {
      logAlert('HIGH', fullPath, `Sensitive file ${eventType} detected!`);
    }

    // 2. Real-time SHA-256 baseline check for whitehat-auditor files
    if (baseline[relLocal]) {
      const currentHash = hashFile(fullPath);
      if (!currentHash) {
        logAlert('CRITICAL', relLocal, 'Tracked security module DELETED!');
      } else if (currentHash !== baseline[relLocal]) {
        logAlert('CRITICAL', relLocal, 'Tracked security module MODIFIED (SHA-256 mismatch)!');
      }
    }
  });

  console.log(`Watching in real time: ${dir}`);
}

console.log(`\nReal-time File Integrity & Secret Watcher active (logging to ${ALERT_LOG})...`);
