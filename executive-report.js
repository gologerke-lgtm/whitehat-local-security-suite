const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const projectsDir = path.resolve(process.env.HOME, 'projects');

const SUITE_CHECKS = [
  { name: '1. Local Port & Exposure Scan', cmd: 'node scanner.js --start 1 --end 9000' },
  { name: '2. Source Code Secret & .env Audit', cmd: `node secret-scanner.js "${projectsDir}"` },
  { name: '3. Access Log Intrusion Detection', cmd: 'node log-analyzer.js sample-access.log' },
  { name: '4. Supply-Chain & CVE Dependency Audit', cmd: `node dep-auditor.js "${projectsDir}"` },
  { name: '5. SHA-256 File Integrity Verification', cmd: 'node fim-monitor.js verify' },
  { name: '6. JWT Token Security Inspection', cmd: 'node jwt-auditor.js' },
  { name: '7. External TLS/SSL Certificate Check', cmd: 'node tls-auditor.js example.com' },
  { name: '8. Socket & Firewall Posture Audit', cmd: 'node firewall-auditor.js' },
  { name: '9. DNS & Email Spoofing Defense (SPF/DMARC)', cmd: 'node dns-auditor.js github.com' },
  { name: '10. Automated Incident Response & Quarantine', cmd: 'node incident-responder.js --include-local' },
];

function escapeHtml(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

console.log('Executing full 10-point whitehat security suite...\n');

const sectionsHtml = SUITE_CHECKS.map((item) => {
  process.stdout.write(`Running ${item.name}... `);
  let output = '';
  let statusBadge = 'PASS';
  try {
    output = execSync(item.cmd, { encoding: 'utf8', maxBuffer: 1024 * 1024 * 20 });
    if (/CRITICAL|HIGH|VULNERABLE|ALERT|QUARANTINED|Probe|Attempt|Burst/i.test(output)) {
      statusBadge = 'FINDINGS';
    }
    console.log(`[${statusBadge}]`);
  } catch (err) {
    output = (err.stdout || '') + (err.stderr || '') || err.message;
    statusBadge = 'FINDINGS';
    console.log(`[${statusBadge}]`);
  }

  const badgeColor = statusBadge === 'PASS' ? '#238636' : '#d29922';
  return `
    <section style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:18px;margin-bottom:18px;">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <h2 style="margin:0;color:#58a6ff;font-size:1.1rem;">${escapeHtml(item.name)}</h2>
        <span style="background:${badgeColor};color:#fff;padding:3px 10px;border-radius:12px;font-size:0.75rem;font-weight:700;">${statusBadge}</span>
      </div>
      <pre style="margin:0;background:#0d1117;padding:12px;border-radius:6px;overflow-x:auto;color:#c9d1d9;font-size:0.85rem;">${escapeHtml(output.trim())}</pre>
    </section>`;
}).join('\n');

const fullHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Whitehat Executive Security Report</title>
</head>
<body style="font-family:system-ui,monospace;background:#0d1117;color:#c9d1d9;max-width:1100px;margin:0 auto;padding:28px;">
  <header style="border-bottom:1px solid #30363d;padding-bottom:16px;margin-bottom:24px;">
    <h1 style="margin:0 0 6px 0;color:#58a6ff;">Whitehat Local Security Suite — Executive Report</h1>
    <p style="margin:0;color:#8b949e;">Generated: ${new Date().toISOString()} | Workspace: ${escapeHtml(projectsDir)}</p>
  </header>
  ${sectionsHtml}
</body>
</html>`;

fs.writeFileSync('executive-security-report.html', fullHtml, 'utf8');
console.log('\nSaved executive-security-report.html!');
