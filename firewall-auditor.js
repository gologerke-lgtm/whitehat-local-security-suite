const { execSync } = require('child_process');

function runCmd(cmd) {
  try {
    return execSync(cmd, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] });
  } catch {
    return '';
  }
}

function auditSocketsAndFirewall() {
  console.log('Auditing active listening sockets & local firewall posture...\n');

  const ssOutput = runCmd('ss -tulnp');
  const lines = ssOutput.split('\n').slice(1).filter(Boolean);
  const findings = [];
  const recommendedRules = [];

  for (const line of lines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 5) continue;

    const proto = parts[0];
    const localAddr = parts[4];
    const processInfo = parts.slice(6).join(' ') || 'unknown';

    const lastColon = localAddr.lastIndexOf(':');
    const bindIp = localAddr.slice(0, lastColon);
    const port = localAddr.slice(lastColon + 1);

    const isExposed = bindIp === '0.0.0.0' || bindIp === '*' || bindIp === '[::]' || bindIp === '::';
    const procMatch = processInfo.match(/\("([^"]+)"/);
    const procName = procMatch ? procMatch[1] : 'system/unknown';

    findings.push({
      proto: proto.toUpperCase(),
      bindAddress: bindIp,
      port,
      process: procName,
      exposure: isExposed ? 'PUBLIC (0.0.0.0/::)' : 'LOCALHOST ONLY',
    });

    if (isExposed && port !== '53') {
      recommendedRules.push(`sudo ufw deny ${port}/${proto.startsWith('udp') ? 'udp' : 'tcp'}  # Block external access to ${procName}`);
    }
  }

  if (findings.length === 0) {
    console.log('No active listening sockets detected.');
  } else {
    console.table(findings);
  }

  const ufwStatus = runCmd('ufw status');
  console.log('\nFirewall (UFW) Posture:');
  console.log(ufwStatus ? ufwStatus.trim() : 'UFW not active or requires root privileges (WSL2 shares Windows Defender Firewall).');

  if (recommendedRules.length > 0) {
    console.log('\nGenerated Hardening Recommendations:');
    recommendedRules.forEach((r) => console.log('  ' + r));
  }
}

auditSocketsAndFirewall();
