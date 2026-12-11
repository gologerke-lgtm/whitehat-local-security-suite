const fs = require('fs');
const { execSync } = require('child_process');

function auditArpTable() {
  console.log('Inspecting kernel ARP neighbor table (/proc/net/arp) for MitM / ARP spoofing...\n');

  if (!fs.existsSync('/proc/net/arp')) {
    console.log('/proc/net/arp not available in this environment.');
    return;
  }

  const lines = fs.readFileSync('/proc/net/arp', 'utf8').split('\n').slice(1).filter(Boolean);
  const macToIps = new Map();
  const entries = [];

  for (const line of lines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 6) continue;
    const [ip, hwType, flags, mac, mask, device] = parts;
    if (mac === '00:00:00:00:00:00') continue;

    if (!macToIps.has(mac)) macToIps.set(mac, []);
    macToIps.get(mac).push(ip);

    entries.push({ ip, mac, device, flags });
  }

  const findings = entries.map((e) => {
    const sharedIps = macToIps.get(e.mac) || [];
    const isDuplicateMac = sharedIps.length > 1;
    return {
      ...e,
      status: isDuplicateMac ? `ALERT: DUPLICATE MAC (${sharedIps.join(', ')})` : 'OK (Unique MAC)',
    };
  });

  if (findings.length === 0) {
    console.log('No active ARP entries found.');
  } else {
    console.table(findings);
  }

  try {
    const route = execSync('ip route show default', { encoding: 'utf8' }).trim();
    console.log('\nDefault Gateway Route:', route || 'None');
  } catch {
    // Ignore if iproute2 unavailable
  }
}

auditArpTable();
