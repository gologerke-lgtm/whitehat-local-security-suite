const fs = require('fs');
const path = require('path');

const findings = [];

// 1. Audit /etc/ssh/sshd_config if present
const sshdConfigPath = '/etc/ssh/sshd_config';
if (fs.existsSync(sshdConfigPath)) {
  try {
    const lines = fs.readFileSync(sshdConfigPath, 'utf8').split('\n');
    const activeDirectives = {};

    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const [key, ...rest] = line.split(/\s+/);
      activeDirectives[key.toLowerCase()] = rest.join(' ');
    }

    if (activeDirectives['permitrootlogin'] && activeDirectives['permitrootlogin'].toLowerCase() !== 'no') {
      findings.push({ target: sshdConfigPath, check: 'PermitRootLogin', severity: 'CRITICAL', status: `Set to "${activeDirectives['permitrootlogin']}" (should be "no")` });
    } else {
      findings.push({ target: sshdConfigPath, check: 'PermitRootLogin', severity: 'INFO', status: 'Hardened (no or default)' });
    }

    if (activeDirectives['passwordauthentication']?.toLowerCase() === 'yes') {
      findings.push({ target: sshdConfigPath, check: 'PasswordAuthentication', severity: 'HIGH', status: 'Enabled (prefer SSH key-only auth)' });
    } else {
      findings.push({ target: sshdConfigPath, check: 'PasswordAuthentication', severity: 'INFO', status: 'Disabled or default' });
    }

    if (activeDirectives['permitemptypasswords']?.toLowerCase() === 'yes') {
      findings.push({ target: sshdConfigPath, check: 'PermitEmptyPasswords', severity: 'CRITICAL', status: 'Enabled (severe vulnerability)' });
    }
  } catch (err) {
    findings.push({ target: sshdConfigPath, check: 'Read Access', severity: 'INFO', status: `Restricted (${err.code})` });
  }
} else {
  findings.push({ target: sshdConfigPath, check: 'SSH Daemon', severity: 'INFO', status: 'sshd_config not installed (minimal attack surface)' });
}

// 2. Audit ~/.ssh key permissions (must not be group/world readable)
const sshDir = path.join(process.env.HOME, '.ssh');
if (fs.existsSync(sshDir)) {
  const dirMode = fs.statSync(sshDir).mode & 0o777;
  findings.push({
    target: '~/.ssh',
    check: 'Directory Permissions',
    severity: dirMode <= 0o700 ? 'INFO' : 'HIGH',
    status: `0${dirMode.toString(8)} (${dirMode <= 0o700 ? 'Secure 0700' : 'Too permissive, run chmod 700 ~/.ssh'})`,
  });

  for (const file of fs.readdirSync(sshDir)) {
    if (file.endsWith('.pub') || file === 'known_hosts' || file === 'config') continue;
    const keyPath = path.join(sshDir, file);
    if (!fs.statSync(keyPath).isFile()) continue;
    const mode = fs.statSync(keyPath).mode & 0o777;
    findings.push({
      target: `~/.ssh/${file}`,
      check: 'Private Key Permissions',
      severity: mode <= 0o600 ? 'INFO' : 'CRITICAL',
      status: `0${mode.toString(8)} (${mode <= 0o600 ? 'Secure 0600' : 'EXPOSED! Run chmod 600'})`,
    });
  }
} else {
  findings.push({ target: '~/.ssh', check: 'User SSH Keys', severity: 'INFO', status: 'No ~/.ssh directory found' });
}

console.log('Auditing SSH Server & Local Key Permissions:\n');
console.table(findings);
