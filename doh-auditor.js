const dns = require('dns').promises;

async function queryDoh(providerName, url, domain) {
  const start = Date.now();
  const res = await fetch(`${url}?name=${encodeURIComponent(domain)}&type=A`, {
    headers: { Accept: 'application/dns-json' },
  });
  if (!res.ok) throw new Error(`${providerName} HTTP ${res.status}`);
  const data = await res.json();
  const aRecords = (data.Answer || []).filter((r) => r.type === 1).map((r) => r.data);
  return { resolver: providerName, latencyMs: `${Date.now() - start}ms`, resolvedIps: aRecords.sort().join(', ') || 'NONE' };
}

async function compareDnsIntegrity(domain) {
  console.log(`Comparing Local System DNS vs. Encrypted DNS-over-HTTPS (DoH) for: ${domain}\n`);

  const localStart = Date.now();
  let localIps = 'ERROR';
  try {
    const ips = await dns.resolve4(domain);
    localIps = ips.sort().join(', ');
  } catch {
    localIps = 'NXDOMAIN';
  }
  const localRow = { resolver: 'Local OS Resolver', latencyMs: `${Date.now() - localStart}ms`, resolvedIps: localIps };

  const [cf, google] = await Promise.all([
    queryDoh('Cloudflare DoH (1.1.1.1)', 'https://cloudflare-dns.com/dns-query', domain),
    queryDoh('Google DoH (8.8.8.8)', 'https://dns.google/resolve', domain),
  ]);

  const rows = [localRow, cf, google];
  console.table(rows);

  const dohConsistent = cf.resolvedIps === google.resolvedIps && cf.resolvedIps !== 'NONE';
  const localMatchesDoh = localRow.resolvedIps === cf.resolvedIps;

  if (dohConsistent && localMatchesDoh) {
    console.log('INTEGRITY VERIFIED: Local DNS matches encrypted DoH resolvers (no DNS hijacking detected).');
  } else {
    console.log('WARNING: Local DNS response differs from encrypted DoH resolvers — inspect for DNS cache poisoning or split-horizon overrides.');
  }
}

const target = process.argv[2] || 'github.com';
compareDnsIntegrity(target).catch((err) => {
  console.error(`DoH audit failed: ${err.message}`);
  process.exit(1);
});
