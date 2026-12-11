const fs = require('fs');

const SIEM_FILE = 'siem-events.jsonl';
if (!fs.existsSync(SIEM_FILE)) {
  console.error('Run "node siem-exporter.js" first to generate siem-events.jsonl');
  process.exit(1);
}

const filterArg = (process.argv[2] || '').toUpperCase();
const events = fs
  .readFileSync(SIEM_FILE, 'utf8')
  .split('\n')
  .filter(Boolean)
  .map((line) => JSON.parse(line));

const filtered = filterArg
  ? events.filter((e) => e.event.severity === filterArg || e.event.category.toUpperCase().includes(filterArg) || (e.source.ip && e.source.ip.includes(filterArg)))
  : events;

console.log(`Threat Hunt Results (${filtered.length} / ${events.length} events${filterArg ? ` matching "${filterArg}"` : ''}):\n`);
console.table(
  filtered.slice(-15).map((e) => ({
    severity: e.event.severity,
    category: e.event.category,
    sourceIp: e.source.ip || '-',
    sourceFile: `${e.event.source_file}:${e.event.line}`,
    message: e.message.slice(0, 55) + (e.message.length > 55 ? '...' : ''),
  }))
);
