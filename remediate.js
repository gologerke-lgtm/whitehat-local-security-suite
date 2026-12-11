const fs = require('fs');
const path = require('path');

const projectsDir = path.resolve(process.env.HOME, 'projects');
const dryRun = process.argv.includes('--dry-run');
const actions = [];

if (!fs.existsSync(projectsDir)) {
  console.error(`Projects directory not found: ${projectsDir}`);
  process.exit(1);
}

for (const entry of fs.readdirSync(projectsDir, { withFileTypes: true })) {
  if (!entry.isDirectory()) continue;
  const repoDir = path.join(projectsDir, entry.name);

  // 1. Ensure .env is protected in .gitignore if .env exists
  const envPath = path.join(repoDir, '.env');
  const gitignorePath = path.join(repoDir, '.gitignore');
  if (fs.existsSync(envPath)) {
    const currentIgnore = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, 'utf8') : '';
    const hasEnvRule = currentIgnore.split('\n').some((l) => l.trim() === '.env');
    if (!hasEnvRule) {
      if (!dryRun) {
        fs.appendFileSync(gitignorePath, (currentIgnore.endsWith('\n') || !currentIgnore ? '' : '\n') + '.env\n', 'utf8');
      }
      actions.push({
        project: entry.name,
        remediation: 'Add .env to .gitignore',
        status: dryRun ? 'WOULD_PATCH (dry-run)' : 'PATCHED',
      });
    }
  }

  // 2. Ensure Git pre-commit secret scanner hook is installed on every Git repo
  const hooksDir = path.join(repoDir, '.git', 'hooks');
  const preCommitPath = path.join(hooksDir, 'pre-commit');
  if (fs.existsSync(hooksDir) && !fs.existsSync(preCommitPath)) {
    if (!dryRun) {
      const hookScript = '#!/bin/sh\nnode ~/whitehat-auditor/secret-scanner.js "$(pwd)"\n';
      fs.writeFileSync(preCommitPath, hookScript, { mode: 0o755 });
    }
    actions.push({
      project: entry.name,
      remediation: 'Install secret-scanner pre-commit hook',
      status: dryRun ? 'WOULD_PATCH (dry-run)' : 'INSTALLED',
    });
  }
}

console.log(`Running Automated Security Remediation Playbook (${dryRun ? 'DRY RUN' : 'LIVE APPLY'})...\n`);
if (actions.length === 0) {
  console.log('All projects already hardened! Zero pending remediations.');
} else {
  console.table(actions);
}
