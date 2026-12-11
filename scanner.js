const net = require('net');
const { execSync } = require('child_process');

const TARGET_HOST = '127.0.0.1';
const TIMEOUT_MS = 500;
const BATCH_SIZE = 100;

function parseArgs() {
  const args = process.argv.slice(2);
  const startIdx = args.indexOf('--start');
  const endIdx = args.indexOf('--end');

  return {
    start: startIdx !== -1 && args[startIdx + 1] ? parseInt(args[startIdx + 1], 10) : 1,
    end: endIdx !== -1 && args[endIdx + 1] ? parseInt(args[endIdx + 1], 10) : 10000,
  };
}

function identifyService(port, banner) {
  const knownPorts = {
    22: 'SSH',
    80: 'HTTP',
    443: 'HTTPS',
    3000: 'Node / Dev Server',
    3306: 'MySQL',
    5000: 'Flask / Dev Server',
    5432: 'PostgreSQL',
    6379: 'Redis',
    8080: 'HTTP Proxy / Alt Web',
    18502: 'Custom Local Service',
  };

  if (banner.includes('HTTP/')) {
    const code = banner.split(' ')[1] || 'Active';
    return `HTTP (${code})`;
  }
  if (banner.includes('SSH')) {
    return 'OpenSSH';
  }
  return knownPorts[port] || 'Unknown TCP Service';
}

function getExposureRisk(port) {
  try {
    const output = execSync('ss -tuln', { encoding: 'utf8' });
    const lines = output.split('\n').filter((line) => line.includes(`:${port} `));
    if (lines.some((line) => { const local = (line.trim().split(/\s+/)[4] || ""); return local.startsWith("0.0.0.0:") || local.startsWith("*:") || local.startsWith("[::]:"); })) {
      return 'HIGH (Exposed 0.0.0.0)';
    }
    return 'LOW (Loopback)';
  } catch {
    return 'UNKNOWN';
  }
}

function scanPort(host, port) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let status = 'CLOSED';
    let banner = '';

    socket.setTimeout(TIMEOUT_MS);

    socket.on('connect', () => {
      status = 'OPEN';
      socket.write('HEAD / HTTP/1.0\r\n\r\n');
    });

    socket.on('data', (data) => {
      banner = data.toString().split('\n')[0].trim();
      socket.destroy();
    });

    socket.on('timeout', () => {
      status = 'FILTERED';
      socket.destroy();
    });

    socket.on('error', () => {
      socket.destroy();
    });

    socket.on('close', () => {
      resolve({
        port,
        status,
        service: status === 'OPEN' ? identifyService(port, banner) : '',
        risk: status === 'OPEN' ? getExposureRisk(port) : '',
        banner: banner || 'No banner',
      });
    });

    socket.connect(port, host);
  });
}

async function runAudit() {
  const { start, end } = parseArgs();
  console.log(`Auditing ${TARGET_HOST} (ports ${start}-${end}) in batches of ${BATCH_SIZE}...\n`);

  const openPorts = [];

  for (let current = start; current <= end; current += BATCH_SIZE) {
    const batchEnd = Math.min(current + BATCH_SIZE - 1, end);
    if (process.stdout.isTTY) {
      process.stdout.write(`\rScanning ports ${current}-${batchEnd}...   `);
    }

    const batch = [];
    for (let p = current; p <= batchEnd; p++) {
      batch.push(scanPort(TARGET_HOST, p));
    }

    const results = await Promise.all(batch);
    openPorts.push(...results.filter((r) => r.status === 'OPEN'));
  }

  if (process.stdout.isTTY) {
    console.log('\n');
  }
  console.log('Scan Complete.');
  if (openPorts.length === 0) {
    console.log('No open ports detected in this range.');
  } else {
    console.table(openPorts);
  }
}

runAudit();
