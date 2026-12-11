const fs = require('fs');

const ATTACK_SIGNATURES = [
  { name: 'Path Traversal Probe', regex: /(\.\.\/|\.\.\\)/i },
  { name: 'SQL Injection Attempt', regex: /(union\s+select|or\s+1=1|drop\s+table|information_schema)/i },
  { name: 'XSS Payload Probe', regex: /(<script|javascript:|onerror=|onload=)/i },
  { name: 'Sensitive File Enumeration', regex: /(\/\.env|\/\.git\/config|\/wp-admin|\/phpmyadmin)/i },
];

function parseLogTimestamp(line) {
  // Matches standard Apache/Nginx timestamp: [11/Dec/2026:14:20:05 +0300]
  const match = line.match(/\[(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s+([+-]\d{4})\]/);
  if (!match) return null;
  const [, day, month, year, time, tz] = match;
  return Date.parse(`${day} ${month} ${year} ${time} GMT${tz}`);
}

function analyzeLogFile(filePath) {
  if (!fs.existsSync(filePath)) {
    console.error(`Log file not found: ${filePath}`);
    process.exit(1);
  }

  const lines = fs.readFileSync(filePath, 'utf8').split('\n').filter(Boolean);
  const ipTimestamps = {};
  const alerts = [];

  lines.forEach((line, idx) => {
    const ipMatch = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    const ip = ipMatch ? ipMatch[0] : 'UNKNOWN_IP';

    let decodedLine = line;
    try {
      decodedLine = decodeURIComponent(line);
    } catch {
      // Keep raw line if malformed URI encoding
    }

    // Track timestamps of HTTP 401/403/404 responses per IP
    if (/\s(401|403|404)\s/.test(line)) {
      const ts = parseLogTimestamp(line) || idx * 1000;
      if (!ipTimestamps[ip]) ipTimestamps[ip] = [];
      ipTimestamps[ip].push(ts);
    }

    // Check decoded request against exploit signatures
    for (const sig of ATTACK_SIGNATURES) {
      if (sig.regex.test(decodedLine)) {
        alerts.push({
          line: idx + 1,
          sourceIp: ip,
          type: sig.name,
          sample: decodedLine.trim().slice(0, 60) + (decodedLine.trim().length > 60 ? '...' : ''),
        });
      }
    }
  });

  // Sliding-window check: 5+ errors within 60 seconds (60,000 ms)
  for (const [ip, times] of Object.entries(ipTimestamps)) {
    times.sort((a, b) => a - b);
    for (let i = 0; i <= times.length - 5; i++) {
      if (times[i + 4] - times[i] <= 60000) {
        alerts.push({
          line: '-',
          sourceIp: ip,
          type: `60s Brute-Force Burst (${times.length} errors)`,
          sample: `5+ failed requests within ${Math.round((times[i + 4] - times[i]) / 1000)}s`,
        });
        break;
      }
    }
  }

  console.log(`Analyzed ${lines.length} log entries in ${filePath}\n`);
  if (alerts.length === 0) {
    console.log('Clean! No intrusion signatures or brute-force bursts detected.');
  } else {
    console.table(alerts);
  }
}

const targetLog = process.argv[2] || 'sample-access.log';
analyzeLogFile(targetLog);
