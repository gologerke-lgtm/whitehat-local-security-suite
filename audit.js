const fs = require('fs');
const { execSync } = require('child_process');

const targetDir = process.argv[2] || process.cwd();
const targetUrl = process.argv[3] || '';

console.log('====================================================');
console.log('   WHITEHAT LOCAL SECURITY SUITE - FULL AUDIT');
console.log('====================================================\n');

const timestamp = new Date().toISOString();
let reportLines = [
  `# Local Security Audit Report`,
  `**Generated:** \${timestamp}  `,
  `**Target Directory:** \`${targetDir}\`\n`,
];

function runModule(title, command) {
  console.log(`▶ Running ${title}...`);
  reportLines.push(`## ${title}\n\`\`\`text`);
  try {
    const output = execSync(command, { encoding: 'utf8' });
    console.log(output);
    reportLines.push(output.trim());
  } catch (err) {
    const out = err.stdout || err.message;
    console.log(out);
    reportLines.push(out.trim());
  }
  reportLines.push('```\n');
}

// 1. Local Port & Exposure Audit
runModule('1. Local Port & Network Exposure Scan', 'node scanner.js --start 1 --end 9000');

// 2. Source Code Secret & .env Leak Audit
runModule('2. Secret & .env Exposure Audit', `node secret-scanner.js "${targetDir}"`);

// 3. Optional HTTP Security Header Audit if a URL is supplied
if (targetUrl) {
  runModule('3. HTTP Security Header & CORS Audit', `node http-auditor.js "${targetUrl}"`);
}

// 4. Access & Application Log Intrusion Audit
runModule('4. Access & Application Log Intrusion Audit', 'node log-analyzer.js sample-access.log');

const reportFile = 'security-report.md';
fs.writeFileSync(reportFile, reportLines.join('\n'), 'utf8');
console.log(`Audit complete! Full report saved to ${reportFile}`);
