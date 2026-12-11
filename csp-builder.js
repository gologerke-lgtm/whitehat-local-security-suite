const crypto = require('crypto');
const fs = require('fs');

function computeSriHash(filePath, algo = 'sha384') {
  const content = fs.readFileSync(filePath);
  const digest = crypto.createHash(algo).update(content).digest('base64');
  return `${algo}-${digest}`;
}

function generateCsp({ allowInlineScripts = false, connectHosts = ["'self'"], imgHosts = ["'self'", 'data:'] } = {}) {
  const scriptSrc = allowInlineScripts ? "'self' 'unsafe-inline'" : "'self'";
  return [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    "style-src 'self' 'unsafe-inline'",
    `img-src ${imgHosts.join(' ')}`,
    `connect-src ${connectHosts.join(' ')}`,
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    'upgrade-insecure-requests',
  ].join('; ');
}

if (require.main === module) {
  const targetAsset = process.argv[2] || 'security-headers.js';
  const sri = computeSriHash(targetAsset);
  const strictCsp = generateCsp({ connectHosts: ["'self'", 'http://127.0.0.1:4000'] });

  console.log('Generated Strict Content-Security-Policy & Subresource Integrity (SRI):\n');
  console.table([
    { artifact: 'Target Asset', value: targetAsset },
    { artifact: 'SRI Integrity Attribute', value: sri },
    { artifact: 'HTML Script Tag', value: `<script src="/${targetAsset}" integrity="${sri}" crossorigin="anonymous"></script>` },
  ]);
  console.log('\nStrict CSP Header:\n ', strictCsp);
}

module.exports = { computeSriHash, generateCsp };
