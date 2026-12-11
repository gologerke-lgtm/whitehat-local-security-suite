const fs = require('fs');
const path = require('path');

const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'release', 'vendor', '.venv', 'venv', '__pycache__']);
const SKIP_EXTENSIONS = new Set([
  '.exe', '.dll', '.so', '.bin', '.lock', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.pdf', '.zip', '.map', '.woff', '.woff2'
]);
const SKIP_FILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'security-report.md', 'executive-security-report.html']);
const MAX_FILE_BYTES = 500 * 1024; // 500 KB

const SECRET_PATTERNS = [
  { name: 'AWS Access Key', regex: /AKIA[0-9A-Z]{16}/g },
  { name: 'Generic API Key / Token', regex: /(api[_-]?key|secret|token|password)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]/gi },
  { name: 'Private Key Block', regex: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: 'GitHub Personal Access Token', regex: /ghp_[A-Za-z0-9]{36}/g },
];

function calculateEntropy(str) {
  const len = str.length;
  const frequencies = {};
  for (const char of str) {
    frequencies[char] = (frequencies[char] || 0) + 1;
  }
  return Object.values(frequencies).reduce((sum, count) => {
    const p = count / len;
    return sum - p * Math.log2(p);
  }, 0);
}

function isBinaryBuffer(buffer) {
  // Check first 512 bytes for null bytes (\x00), a reliable binary indicator
  const slice = buffer.subarray(0, 512);
  return slice.includes(0);
}

function scanDirectory(dirPath, findings = []) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });

  // Check if directory has an unignored .env file
  const hasEnv = entries.some((e) => e.isFile() && e.name === '.env');
  if (hasEnv) {
    const gitignorePath = path.join(dirPath, '.gitignore');
    const isIgnored = fs.existsSync(gitignorePath) &&
      fs.readFileSync(gitignorePath, 'utf8').split('\n').some((l) => l.trim() === '.env');

    if (!isIgnored) {
      findings.push({
        file: path.relative(process.cwd(), path.join(dirPath, '.env')),
        line: 0,
        type: 'CRITICAL: Unignored .env',
        snippet: '.env is missing from .gitignore',
      });
    }
  }

  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);

    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) {
        scanDirectory(fullPath, findings);
      }
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (SKIP_EXTENSIONS.has(ext) || SKIP_FILES.has(entry.name)) continue;

      try {
        const stats = fs.statSync(fullPath);
        if (stats.size > MAX_FILE_BYTES) continue;

        const buffer = fs.readFileSync(fullPath);
        if (isBinaryBuffer(buffer)) continue;

        const lines = buffer.toString('utf8').split('\n');

        lines.forEach((line, index) => {
          // Skip obvious placeholder examples
          if (/your[-_]api[-_]key|example|placeholder|xxxxxx|secret-scan-ignore/i.test(line)) return;

          for (const pattern of SECRET_PATTERNS) {
            if (pattern.regex.test(line)) {
              findings.push({
                file: path.relative(process.cwd(), fullPath),
                line: index + 1,
                type: pattern.name,
                snippet: line.trim().slice(0, 45) + '...',
              });
            }
            pattern.regex.lastIndex = 0;
          }

          const quotedStrings = line.match(/['"]([A-Za-z0-9+/=_-]{24,})['"]/g) || [];
          for (const raw of quotedStrings) {
            const clean = raw.slice(1, -1);
            if (calculateEntropy(clean) > 4.4) {
              findings.push({
                file: path.relative(process.cwd(), fullPath),
                line: index + 1,
                type: `High Entropy (${calculateEntropy(clean).toFixed(2)})`,
                snippet: clean.slice(0, 30) + '...',
              });
            }
          }
        });
      } catch {
        // Skip unreadable files
      }
    }
  }
  return findings;
}

const targetDir = process.argv[2] || process.cwd();
console.log(`Auditing source files for secrets & .env exposure: ${targetDir}\n`);

const leaks = scanDirectory(targetDir);
if (leaks.length === 0) {
  console.log('Clean! No hardcoded secrets or unignored .env files detected.');
  process.exit(0);
} else {
  console.table(leaks);
  process.exit(1);
}
