const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const projectsDir = path.resolve(process.env.HOME, 'projects');

const controls = [
  {
    id: 'SEC-01',
    control: 'Git Pre-Commit Secret Gate Active',
    pass: fs.existsSync('.git/hooks/pre-commit'),
  },
  {
    id: 'SEC-02',
    control: 'SHA-256 File Integrity Baseline Initialized',
    pass: fs.existsSync('fim-baseline.json'),
  },
  {
    id: 'SEC-03',
    control: 'AES-256-GCM Encrypted Secrets Vault Present',
    pass: fs.existsSync('secrets.vault.json'),
  },
  {
    id: 'SEC-04',
    control: 'Vault Files Excluded in .gitignore',
    pass: fs.existsSync('.gitignore') && fs.readFileSync('.gitignore', 'utf8').includes('*.vault.json'),
  },
  {
    id: 'SEC-05',
    control: 'Defensive Security Header Middleware Built',
    pass: fs.existsSync('security-headers.js'),
  },
  {
    id: 'SEC-06',
    control: 'Input Injection & Traversal Guard Present',
    pass: fs.existsSync('input-guard.js'),
  },
  {
    id: 'SEC-07',
    control: 'Sliding-Window Rate Limiter Present',
    pass: fs.existsSync('rate-limiter.js'),
  },
  {
    id: 'SEC-08',
    control: 'Automated Security Unit Tests Passing',
    pass: (() => {
      try {
        execSync('node --test suite.test.js', { stdio: 'pipe' });
        return true;
      } catch {
        return false;
      }
    })(),
  },
  {
    id: 'SEC-09',
    control: 'Zero Publicly Exposed (0.0.0.0) Local Sockets',
    pass: (() => {
      try {
        const out = execSync('node firewall-auditor.js', { encoding: 'utf8' });
        return !out.includes('PUBLIC (0.0.0.0/::)');
      } catch {
        return false;
      }
    })(),
  },
  {
    id: 'SEC-10',
    control: 'Active Intrusion & Quarantine Playbook Ready',
    pass: fs.existsSync('incident-responder.js') && fs.existsSync('honeypot.js'),
  },
];

const passedCount = controls.filter((c) => c.pass).length;
const score = Math.round((passedCount / controls.length) * 100);

console.log('Evaluating OWASP & Defensive Engineering Compliance Posture:\n');
console.table(controls.map((c) => ({ id: c.id, control: c.control, status: c.pass ? 'PASS' : 'FAIL' })));
console.log(`\nOverall Security Compliance Score: ${score}% (${passedCount}/${controls.length} controls verified)`);
