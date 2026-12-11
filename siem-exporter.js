const fs = require('fs');

const SOURCES = [
  { file: 'sample-access.log', category: 'web-access', defaultSeverity: 'INFO' },
  { file: 'honeypot-intrusion.log', category: 'honeypot-trap', defaultSeverity: 'CRITICAL' },
  { file: 'realtime-alerts.log', category: 'fim-watcher', defaultSeverity: 'HIGH' },
  { file: 'proxy-waf.log', category: 'waf-block', defaultSeverity: 'HIGH' },
  { file: 'scheduler-audit.log', category: 'audit-heartbeat', defaultSeverity: 'INFO' },
];

const OUTPUT_FILE = 'siem-events.jsonl';
const normalizedEvents = [];
const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, INFO: 0 };

for (const src of SOURCES) {
  if (!fs.existsSync(src.file)) continue;
  const lines = fs.readFileSync(src.file, 'utf8').split('\n').filter(Boolean);

  lines.forEach((rawLine, index) => {
    const ipMatch = rawLine.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    let severity = src.defaultSeverity;

    if (/CRITICAL|SQL_INJECTION|DELETED|MODIFIED/i.test(rawLine)) severity = 'CRITICAL';
    else if (/HIGH|WAF_BLOCK|401|403|\.\.\//i.test(rawLine)) severity = 'HIGH';
    else if (/404|FINDINGS/i.test(rawLine)) severity = 'MEDIUM';

    summary[severity] = (summary[severity] || 0) + 1;

    normalizedEvents.push({
      '@timestamp': new Date().toISOString(),
      event: { category: src.category, severity, source_file: src.file, line: index + 1 },
      source: { ip: ipMatch ? ipMatch[0] : null },
      message: rawLine.trim(),
    });
  });
}

fs.writeFileSync(
  OUTPUT_FILE,
  normalizedEvents.map((e) => JSON.stringify(e)).join('\n') + (normalizedEvents.length ? '\n' : ''),
  'utf8'
);

console.log(`Normalized ${normalizedEvents.length} security events into ${OUTPUT_FILE}\n`);
console.table([summary]);
