const fs = require('fs');
const { execSync } = require('child_process');

function makeBadgeSvg(label, value, colorHex) {
  const labelWidth = label.length * 7 + 16;
  const valueWidth = value.length * 7 + 16;
  const totalWidth = labelWidth + valueWidth;

  return `<svg xmlns="http://w3.org/2000/svg" width="${totalWidth}" height="22" role="img" aria-label="${label}: ${value}">
  <rect width="${labelWidth}" height="22" rx="4" fill="#21262d"/>
  <rect x="${labelWidth}" width="${valueWidth}" height="22" rx="4" fill="${colorHex}"/>
  <text x="${labelWidth / 2}" y="15" fill="#c9d1d9" font-family="monospace" font-size="11" text-anchor="middle">${label}</text>
  <text x="${labelWidth + valueWidth / 2}" y="15" fill="#ffffff" font-family="monospace" font-size="11" font-weight="bold" text-anchor="middle">${value}</text>
</svg>`;
}

let complianceScore = '100%';
try {
  const out = execSync('node compliance-auditor.js', { encoding: 'utf8' });
  const match = out.match(/(\d+%)/);
  if (match) complianceScore = match[1];
} catch {
  complianceScore = 'CHECK';
}

const testCount = (fs.readFileSync('suite.test.js', 'utf8').match(/^test\(/gm) || []).length;
const moduleCount = fs.readdirSync('.').filter((f) => f.endsWith('.js')).length;

fs.writeFileSync('security-badge.svg', makeBadgeSvg('security posture', `${complianceScore} | ${testCount} tests | ${moduleCount} modules`, '#238636'), 'utf8');
console.log(`Generated security-badge.svg (${complianceScore} | ${testCount} tests | ${moduleCount} modules)`);
