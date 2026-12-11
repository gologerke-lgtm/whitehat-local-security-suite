const SECURITY_HEADERS = [
  {
    name: 'content-security-policy',
    severity: 'HIGH',
    issue: 'Missing CSP (vulnerable to XSS & injection)',
  },
  {
    name: 'x-frame-options',
    severity: 'MEDIUM',
    issue: 'Missing X-Frame-Options (vulnerable to Clickjacking)',
  },
  {
    name: 'x-content-type-options',
    severity: 'LOW',
    issue: 'Missing nosniff (MIME-sniffing risk)',
  },
  {
    name: 'strict-transport-security',
    severity: 'MEDIUM',
    issue: 'Missing HSTS (downgrade risk on HTTPS)',
  },
  {
    name: 'referrer-policy',
    severity: 'LOW',
    issue: 'Missing Referrer-Policy (leaks full URLs on navigation)',
  },
];

async function auditUrl(targetUrl) {
  console.log(`Auditing HTTP security headers & CORS on: ${targetUrl}\n`);
  const findings = [];

  try {
    const response = await fetch(targetUrl, {
      method: 'GET',
      headers: { Origin: 'https://example.com' },
    });

    console.log(`HTTP Status: ${response.status} ${response.statusText}\n`);

    // 1. Audit missing defensive headers
    for (const header of SECURITY_HEADERS) {
      const value = response.headers.get(header.name);
      if (!value) {
        findings.push({
          check: header.name,
          severity: header.severity,
          status: 'MISSING',
          details: header.issue,
        });
      } else {
        findings.push({
          check: header.name,
          severity: 'INFO',
          status: 'PRESENT',
          details: value.slice(0, 45) + (value.length > 45 ? '...' : ''),
        });
      }
    }

    // 2. Audit CORS reflection / wildcard misconfigurations
    const allowOrigin = response.headers.get('access-control-allow-origin');
    const allowCreds = response.headers.get('access-control-allow-credentials');

    if (allowOrigin === 'https://example.com' && allowCreds === 'true') {
      findings.push({
        check: 'CORS Policy',
        severity: 'CRITICAL',
        status: 'VULNERABLE',
        details: 'Reflects arbitrary Origin with Allow-Credentials: true',
      });
    } else if (allowOrigin === '*') {
      findings.push({
        check: 'CORS Policy',
        severity: 'MEDIUM',
        status: 'PERMISSIVE',
        details: 'Wildcard Access-Control-Allow-Origin: *',
      });
    }

    // 3. Audit server fingerprint disclosure
    const poweredBy = response.headers.get('x-powered-by');
    if (poweredBy) {
      findings.push({
        check: 'x-powered-by',
        severity: 'LOW',
        status: 'EXPOSED',
        details: `Leaks tech stack: ${poweredBy}`,
      });
    }

    console.table(findings);
  } catch (err) {
    console.error(`Connection failed: ${err.message}`);
  }
}

const target = process.argv[2] || 'http://127.0.0.1:8080';
auditUrl(target);
