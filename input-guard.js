const path = require('path');

function resolveSafePath(baseDir, userPath) {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, userPath);
  if (resolvedTarget !== resolvedBase && !resolvedTarget.startsWith(resolvedBase + path.sep)) {
    throw new Error(`Path traversal blocked: "${userPath}" escapes ${resolvedBase}`);
  }
  return resolvedTarget;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function detectInjection(input) {
  const val = String(input);
  const flags = [];
  if (/[;&|`$]|\$\(/.test(val)) flags.push('SHELL_METACHAR');
  if (/(\bunion\b\s+\bselect\b|\bor\b\s+1=1|--\s*$|;\s*drop\b)/i.test(val)) flags.push('SQL_INJECTION');
  if (/<script|javascript:|on\w+\s*=/i.test(val)) flags.push('XSS_PAYLOAD');
  return { safe: flags.length === 0, flags };
}

// Self-test suite when run directly: node input-guard.js
if (require.main === module) {
  const tests = [
    { label: 'Safe relative file', fn: () => resolveSafePath('/var/www/uploads', 'reports/q4.pdf') },
    { label: 'Traversal attack', fn: () => resolveSafePath('/var/www/uploads', '../../etc/passwd') },
    { label: 'XSS payload', fn: () => escapeHtml('<img src=x onerror=alert(1)>') },
    { label: 'Command injection', fn: () => JSON.stringify(detectInjection('file.txt; rm -rf /')) },
    { label: 'SQLi probe', fn: () => JSON.stringify(detectInjection("admin' OR 1=1 --")) },
  ];

  const results = tests.map((t) => {
    try {
      return { test: t.label, outcome: 'HANDLED', output: t.fn() };
    } catch (err) {
      return { test: t.label, outcome: 'BLOCKED', output: err.message };
    }
  });

  console.log('Running Input Guard & Injection Defense self-tests:\n');
  console.table(results);
}

module.exports = { resolveSafePath, escapeHtml, detectInjection };
