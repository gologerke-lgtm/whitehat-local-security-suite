function applySecurityHeaders(req, res, options = {}) {
  const allowedOrigins = options.allowedOrigins || ['http://127.0.0.1:4000', 'http://localhost:3000'];
  const origin = req.headers.origin;

  // 1. Strict Origin-Allowlisted CORS (prevents arbitrary origin reflection)
  if (origin && allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }

  // 2. Core Browser Defense Headers
  res.setHeader('Content-Security-Policy', options.csp || "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');

  // 3. Strip server fingerprinting headers
  res.removeHeader('X-Powered-By');
}

// Self-test server when executed directly: node security-headers.js
if (require.main === module) {
  const http = require('http');
  const server = http.createServer((req, res) => {
    applySecurityHeaders(req, res);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'hardened', timestamp: new Date().toISOString() }));
  });

  server.listen(4001, '127.0.0.1', () => {
    console.log('Hardened test server listening on http://127.0.0.1:4001');
  });
}

module.exports = { applySecurityHeaders };
