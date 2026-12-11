const readline = require('readline');
const { execSync } = require('child_process');
const path = require('path');

const projectsDir = path.resolve(process.env.HOME, 'projects');

const MENU = [
  { key: '1', label: 'Port & Network Exposure Scanner (1-9000)', cmd: 'node scanner.js --start 1 --end 9000' },
  { key: '2', label: 'Source Code Secret & .env Leak Scanner', cmd: `node secret-scanner.js "${projectsDir}"` },
  { key: '3', label: 'HTTP Security Header & CORS Auditor (Port 4000)', cmd: 'node http-auditor.js http://127.0.0.1:4000' },
  { key: '4', label: 'Access Log Intrusion & Brute-Force Analyzer', cmd: 'node log-analyzer.js sample-access.log' },
  { key: '5', label: 'Supply-Chain & CVE Dependency Auditor', cmd: `node dep-auditor.js "${projectsDir}"` },
  { key: '6', label: 'SHA-256 File Integrity Monitor (Verify)', cmd: 'node fim-monitor.js verify' },
  { key: '7', label: 'JWT Weak-Secret & Claim Inspector', cmd: 'node jwt-auditor.js' },
  { key: '8', label: 'TLS/SSL Certificate & Protocol Auditor', cmd: 'node tls-auditor.js example.com' },
  { key: '9', label: 'Local Socket & Firewall Posture Auditor', cmd: 'node firewall-auditor.js' },
  { key: '10', label: 'DNS & Email Spoofing Auditor (SPF/DMARC/CAA)', cmd: 'node dns-auditor.js github.com' },
  { key: '11', label: 'Automated IP Quarantine & Incident Responder', cmd: 'node incident-responder.js --include-local' },
  { key: '12', label: 'Container & Docker Configuration Auditor', cmd: `node docker-auditor.js "${projectsDir}"` },
  { key: '13', label: 'Generate Full 10-Point HTML Executive Report', cmd: 'node executive-report.js' },
];

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });

function showMenu() {
  console.log('\n====================================================');
  console.log('   WHITEHAT LOCAL SECURITY SUITE — MASTER CLI');
  console.log('====================================================');
  MENU.forEach((m) => console.log(`  [${m.key.padStart(2, ' ')}] ${m.label}`));
  console.log('  [ 0] Exit\n');

  rl.question('Select module number: ', (choice) => {
    const trimmed = choice.trim();
    if (trimmed === '0') {
      rl.close();
      return;
    }
    const selected = MENU.find((m) => m.key === trimmed);
    if (!selected) {
      console.log('Invalid selection.');
      return showMenu();
    }
    console.log(`\n▶ Executing: ${selected.label}\n`);
    try {
      execSync(selected.cmd, { stdio: 'inherit' });
    } catch {
      // Module exited with findings code
    }
    showMenu();
  });
}

showMenu();
