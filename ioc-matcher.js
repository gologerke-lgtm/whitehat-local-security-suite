const fs = require('fs');
const { execSync } = require('child_process');

const IOC_FEED = {
  maliciousIps: new Set(['185.220.101.4', '45.33.32.156', '198.51.100.42', '203.0.113.88']),
  maliciousDomains: new Set(['example.com', 'c2-dropper.badguy.test', 'phish-login.invalid']),
  knownMalwareHashes: new Set([
    '44d88612fea8a8f36de82e1278abb02f', // EICAR test signature
    '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', // EICAR SHA-256
  ]),
};

const hits = [];

// 1. Scan local log files for known malicious IPs or C2 domains
for (const logFile of ['sample-access.log', 'honeypot-intrusion.log', 'realtime-alerts.log']) {
  if (!fs.existsSync(logFile)) continue;
  const lines = fs.readFileSync(logFile, 'utf8').split('\n').filter(Boolean);

  lines.forEach((line, idx) => {
    for (const badIp of IOC_FEED.maliciousIps) {
      if (line.includes(badIp)) {
        hits.push({ source: `${logFile}:${idx + 1}`, indicator: badIp, type: 'MALICIOUS_IP', action: 'BLOCK / QUARANTINE' });
      }
    }
    for (const badDomain of IOC_FEED.maliciousDomains) {
      if (line.toLowerCase().includes(badDomain)) {
        hits.push({ source: `${logFile}:${idx + 1}`, indicator: badDomain, type: 'C2_DOMAIN', action: 'DNS SINKHOLE' });
      }
    }
  });
}

// 2. Check active TCP connections (ss -tn) against IOC IP feed
try {
  const activeConns = execSync('ss -tn', { encoding: 'utf8' });
  for (const badIp of IOC_FEED.maliciousIps) {
    if (activeConns.includes(badIp)) {
      hits.push({ source: 'LIVE_SOCKET (ss -tn)', indicator: badIp, type: 'ACTIVE_C2_CONN', action: 'KILL SOCKET IMMEDIATELY' });
    }
  }
} catch {
  // Ignore if ss unavailable
}

// 3. Cross-check fim-baseline.json SHA-256 hashes against known malware hashes
if (fs.existsSync('fim-baseline.json')) {
  const baseline = JSON.parse(fs.readFileSync('fim-baseline.json', 'utf8'));
  for (const [file, hash] of Object.entries(baseline)) {
    if (IOC_FEED.knownMalwareHashes.has(hash)) {
      hits.push({ source: file, indicator: hash.slice(0, 16) + '...', type: 'MALWARE_HASH', action: 'ISOLATE FILE' });
    }
  }
}

console.log('Cross-referencing logs, live sockets, and FIM hashes against Threat Intel IOC feed...\n');
if (hits.length === 0) {
  console.log('Clean! Zero Threat Intelligence IOC matches detected.');
} else {
  console.table(hits);
}
