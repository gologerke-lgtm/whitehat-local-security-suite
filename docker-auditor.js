const fs = require('fs');
const path = require('path');

const IGNORE_DIRS = new Set(['node_modules', '.git', '.venv', 'venv', 'dist', 'build', 'release']);
const findings = [];

function auditDockerfile(filePath) {
  const rel = path.relative(process.cwd(), filePath);
  const lines = fs.readFileSync(filePath, 'utf8').split('\n');
  let hasNonRootUser = false;

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) return;

    if (/^FROM\s+\S+:latest\b/i.test(line) || (/^FROM\s+[^\s:@]+$/i.test(line) && !/^FROM\s+scratch$/i.test(line))) {
      findings.push({ file: rel, line: idx + 1, severity: 'MEDIUM', issue: 'Unpinned or :latest base image tag' });
    }
    if (/^USER\s+(?!root\b|0\b)\S+/i.test(line)) {
      hasNonRootUser = true;
    }
    if (/^ENV\s+.*(SECRET|TOKEN|PASSWORD|API_KEY)\s*=\s*\S+/i.test(line)) {
      findings.push({ file: rel, line: idx + 1, severity: 'CRITICAL', issue: 'Hardcoded secret baked into image ENV layer' });
    }
    if (/curl\s+.*\|\s*(sh|bash)/i.test(line)) {
      findings.push({ file: rel, line: idx + 1, severity: 'HIGH', issue: 'Unverified remote script piped to shell' });
    }
  });

  if (!hasNonRootUser) {
    findings.push({ file: rel, line: '-', severity: 'HIGH', issue: 'Container runs as root (no non-root USER directive)' });
  }
}

function auditComposeFile(filePath) {
  const rel = path.relative(process.cwd(), filePath);
  const lines = fs.readFileSync(filePath, 'utf8').split('\n');

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    if (/privileged:\s*true/i.test(line)) {
      findings.push({ file: rel, line: idx + 1, severity: 'CRITICAL', issue: 'Privileged container mode enabled' });
    }
    if (line.includes('/var/run/docker.sock')) {
      findings.push({ file: rel, line: idx + 1, severity: 'CRITICAL', issue: 'Docker daemon socket mounted (host escape risk)' });
    }
    if (/network_mode:\s*["']?host["']?/i.test(line)) {
      findings.push({ file: rel, line: idx + 1, severity: 'HIGH', issue: 'Host network namespace shared with container' });
    }
  });
}

function scanDir(dirPath) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) scanDir(fullPath);
    } else if (entry.isFile()) {
      if (entry.name === 'Dockerfile' || entry.name.startsWith('Dockerfile.')) {
        auditDockerfile(fullPath);
      } else if (/^docker-compose.*\.ya?ml$/i.test(entry.name)) {
        auditComposeFile(fullPath);
      }
    }
  }
}

const targetDir = process.argv[2] || process.cwd();
console.log(`Auditing container & Docker configurations in: ${targetDir}\n`);
scanDir(targetDir);

if (findings.length === 0) {
  console.log('Clean! No Dockerfile or docker-compose security issues detected.');
} else {
  console.table(findings);
}
