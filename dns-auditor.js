const dns = require('dns').promises;

async function auditDomainDns(domain) {
  console.log(`Auditing DNS & Email Security posture for: ${domain}\n`);
  const findings = [];

  // 1. Check SPF (Sender Policy Framework) in TXT records
  try {
    const txtRecords = await dns.resolveTxt(domain);
    const flatTxt = txtRecords.map((chunks) => chunks.join(''));
    const spf = flatTxt.find((r) => r.startsWith('v=spf1'));
    if (spf) {
      const strict = spf.includes('-all');
      findings.push({
        record: 'SPF (TXT)',
        status: strict ? 'STRONG (-all)' : 'WEAK (~all/?all)',
        details: spf.slice(0, 60) + (spf.length > 60 ? '...' : ''),
      });
    } else {
      findings.push({ record: 'SPF (TXT)', status: 'MISSING', details: 'No v=spf1 record (vulnerable to email spoofing)' });
    }
  } catch {
    findings.push({ record: 'SPF (TXT)', status: 'ERROR', details: 'No TXT records found' });
  }

  // 2. Check DMARC (_dmarc.domain)
  try {
    const dmarcRecords = await dns.resolveTxt(`_dmarc.${domain}`);
    const dmarc = dmarcRecords.map((c) => c.join('')).find((r) => r.startsWith('v=DMARC1'));
    if (dmarc) {
      const enforced = /p=(reject|quarantine)/i.test(dmarc);
      findings.push({
        record: 'DMARC',
        status: enforced ? 'ENFORCED' : 'MONITOR ONLY (p=none)',
        details: dmarc.slice(0, 60) + (dmarc.length > 60 ? '...' : ''),
      });
    } else {
      findings.push({ record: 'DMARC', status: 'MISSING', details: 'No DMARC policy found' });
    }
  } catch {
    findings.push({ record: 'DMARC', status: 'MISSING', details: 'No _dmarc TXT record configured' });
  }

  // 3. Check CAA (Certificate Authority Authorization)
  try {
    const caaRecords = await dns.resolveCaa(domain);
    if (caaRecords.length > 0) {
      findings.push({
        record: 'CAA',
        status: 'PRESENT',
        details: caaRecords.map((c) => `${c.issue || c.issuewild || c.iodef}`).join(', '),
      });
    } else {
      findings.push({ record: 'CAA', status: 'MISSING', details: 'Any CA can issue certificates for this domain' });
    }
  } catch {
    findings.push({ record: 'CAA', status: 'MISSING', details: 'No CAA records configured' });
  }

  // 4. Check MX (Mail Servers)
  try {
    const mxRecords = await dns.resolveMx(domain);
    findings.push({
      record: 'MX',
      status: mxRecords.length > 0 ? 'CONFIGURED' : 'NONE',
      details: mxRecords.map((m) => `${m.exchange} (prio ${m.priority})`).join(', ') || 'No mail servers',
    });
  } catch {
    findings.push({ record: 'MX', status: 'NONE', details: 'No MX records' });
  }

  console.table(findings);
}

const targetDomain = process.argv[2] || 'github.com';
auditDomainDns(targetDomain);
