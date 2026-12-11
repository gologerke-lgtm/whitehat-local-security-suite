const dns = require('dns').promises;

async function discoverSubdomains(domain) {
  console.log(`Querying Certificate Transparency logs for: ${domain}...\n`);

  const url = "https://" + "crt.sh/?q=%25." + encodeURIComponent(domain) + "&output=json";
  const res = await fetch(url, { headers: { 'User-Agent': 'Whitehat-Local-Auditor/1.0' } });
  if (!res.ok) {
    throw new Error(`CT log query failed with HTTP ${res.status}`);
  }

  const entries = await res.json();
  const uniqueHosts = new Set();

  for (const row of entries) {
    const names = String(row.name_value || '').split('\n');
    for (let name of names) {
      name = name.trim().toLowerCase().replace(/^\*\./, '');
      if (name && name.endsWith(domain) && !name.includes('*')) {
        uniqueHosts.add(name);
      }
    }
  }

  const sampleHosts = Array.from(uniqueHosts).sort().slice(0, 15);
  console.log(`Found ${uniqueHosts.size} unique subdomains in CT logs. Resolving top ${sampleHosts.length}...\n`);

  const results = await Promise.all(
    sampleHosts.map(async (host) => {
      try {
        const ips = await dns.resolve4(host);
        return { subdomain: host, dnsStatus: 'ACTIVE', resolvedIp: ips[0] };
      } catch {
        return { subdomain: host, dnsStatus: 'NXDOMAIN / DANGLING', resolvedIp: '-' };
      }
    })
  );

  console.table(results);
}

const target = process.argv[2] || 'example.com';
discoverSubdomains(target).catch((err) => {
  console.error(`Recon error: ${err.message}`);
  process.exit(1);
});
