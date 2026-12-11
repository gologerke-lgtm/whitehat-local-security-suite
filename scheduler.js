const { execSync } = require('child_process');
const fs = require('fs');

const INTERVAL_MINUTES = parseInt(process.argv[2] || '30', 10);
const LOG_FILE = 'scheduler-audit.log';

function runScheduledCycle() {
  const start = new Date().toISOString();
  console.log(`\n[${start}] Starting automated security audit cycle...`);

  const steps = [
    { label: 'FIM Verify', cmd: 'node fim-monitor.js verify' },
    { label: 'Incident Responder', cmd: 'node incident-responder.js --include-local' },
    { label: 'Executive HTML Report', cmd: 'node executive-report.js' },
  ];

  const summary = [];
  for (const step of steps) {
    try {
      execSync(step.cmd, { stdio: 'pipe' });
      summary.push(`${step.label}: OK`);
    } catch (err) {
      summary.push(`${step.label}: FINDINGS`);
    }
  }

  const logLine = `[${new Date().toISOString()}] Cycle complete -> ${summary.join(' | ')}`;
  console.log(logLine);
  fs.appendFileSync(LOG_FILE, logLine + '\n', 'utf8');
}

console.log(`Whitehat Automated Audit Scheduler active (interval: every ${INTERVAL_MINUTES} min).`);
runScheduledCycle();
setInterval(runScheduledCycle, INTERVAL_MINUTES * 60 * 1000);
