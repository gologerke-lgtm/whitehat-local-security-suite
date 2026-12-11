const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const SUSPICIOUS_PATTERNS = [
  { name: 'Reverse Shell Pattern', regex: /(\/dev\/tcp\/|nc\s+-e|bash\s+-i\s+>&|mkfifo)/i, severity: 'CRITICAL' },
  { name: 'Remote Script Pipe', regex: /(curl|wget)\s+.*\|\s*(sh|bash|python)/i, severity: 'HIGH' },
  { name: 'Encoded Payload Exec', regex: /(base64\s+-d|eval\s*\(\s*atob)/i, severity: 'HIGH' },
  { name: 'Hidden Temp Execution', regex: /(\/tmp\/\.|\/dev\/shm\/)/i, severity: 'MEDIUM' },
];

const findings = [];

function scanText(source, content) {
  const lines = content.split('\n');
  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    for (const pat of SUSPICIOUS_PATTERNS) {
      if (pat.regex.test(trimmed)) {
        findings.push({
          source: `${source}:${idx + 1}`,
          severity: pat.severity,
          indicator: pat.name,
          snippet: trimmed.slice(0, 55) + (trimmed.length > 55 ? '...' : ''),
        });
      }
    }
  });
}

// 1. Check user crontab
try {
  const cronOut = execSync('crontab -l', { encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] });
  scanText('user-crontab', cronOut);
} catch {
  // No user crontab configured
}

// 2. Check shell startup files (~/.bashrc, ~/.profile, ~/.zshrc)
for (const rcFile of ['.bashrc', '.profile', '.zshrc']) {
  const fullPath = path.join(process.env.HOME, rcFile);
  if (fs.existsSync(fullPath)) {
    scanText(`~/${rcFile}`, fs.readFileSync(fullPath, 'utf8'));
  }
}

// 3. Check running processes (ps aux) excluding this auditor itself
try {
  const psOut = execSync('ps aux', { encoding: 'utf8' });
  const filteredPs = psOut
    .split('\n')
    .filter((l) => !l.includes('persistence-auditor.js'))
    .join('\n');
  scanText('ps-aux', filteredPs);
} catch {
  // Ignore if ps unavailable
}

console.log('Hunting for unauthorized Linux persistence mechanisms (cron, shell profiles, processes)...\n');
if (findings.length === 0) {
  console.log('Clean! Zero suspicious persistence entries or backdoor patterns detected.');
} else {
  console.table(findings);
}
