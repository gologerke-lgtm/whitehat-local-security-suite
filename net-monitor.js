const fs = require('fs');

const EXFIL_THRESHOLD_KBPS = parseFloat(process.argv[2] || '500');
const SAMPLE_MS = 2000;

function readProcNetDev() {
  const raw = fs.readFileSync('/proc/net/dev', 'utf8');
  const lines = raw.split('\n').slice(2).filter(Boolean);
  const stats = {};

  for (const line of lines) {
    const [ifacePart, dataPart] = line.split(':');
    if (!dataPart) continue;
    const iface = ifacePart.trim();
    const cols = dataPart.trim().split(/\s+/).map(Number);
    stats[iface] = {
      rxBytes: cols[0],
      rxPackets: cols[1],
      txBytes: cols[8],
      txPackets: cols[9],
    };
  }
  return stats;
}

console.log(`Sampling kernel network interfaces via /proc/net/dev (${SAMPLE_MS / 1000}s window, TX alert > ${EXFIL_THRESHOLD_KBPS} KB/s)...\n`);
const before = readProcNetDev();

setTimeout(() => {
  const after = readProcNetDev();
  const sec = SAMPLE_MS / 1000;
  const report = [];

  for (const [iface, end] of Object.entries(after)) {
    const start = before[iface];
    if (!start) continue;

    const rxKbps = ((end.rxBytes - start.rxBytes) / 1024 / sec).toFixed(2);
    const txKbps = ((end.txBytes - start.txBytes) / 1024 / sec).toFixed(2);
    const txNum = parseFloat(txKbps);

    report.push({
      interface: iface,
      rxRate: `${rxKbps} KB/s`,
      txRate: `${txKbps} KB/s`,
      totalRxMB: (end.rxBytes / (1024 * 1024)).toFixed(2),
      totalTxMB: (end.txBytes / (1024 * 1024)).toFixed(2),
      status: txNum > EXFIL_THRESHOLD_KBPS ? 'ALERT: HIGH TX SPIKE' : 'NORMAL',
    });
  }

  console.table(report);
}, SAMPLE_MS);
