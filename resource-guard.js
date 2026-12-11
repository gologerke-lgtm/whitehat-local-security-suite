const os = require('os');
const fs = require('fs');
const { execSync } = require('child_process');

function auditSystemResources() {
  const totalMemMB = Math.round(os.totalmem() / (1024 * 1024));
  const freeMemMB = Math.round(os.freemem() / (1024 * 1024));
  const usedPct = (((totalMemMB - freeMemMB) / totalMemMB) * 100).toFixed(1);

  const [load1, load5, load15] = os.loadavg();
  const cpuCores = os.cpus().length;

  let procCount = 0;
  let diskUsedPct = 'N/A';
  try {
    procCount = execSync('ps -e --no-headers | wc -l', { encoding: 'utf8' }).trim();
    const dfLine = execSync('df -h / | tail -1', { encoding: 'utf8' }).trim().split(/\s+/);
    diskUsedPct = dfLine[4] || 'N/A';
  } catch {
    // Ignore if commands unavailable
  }

  const metrics = [
    {
      resource: 'RAM Utilization',
      reading: `${totalMemMB - freeMemMB} MB / ${totalMemMB} MB (${usedPct}%)`,
      status: parseFloat(usedPct) > 85 ? 'ALERT: HIGH MEMORY' : 'HEALTHY',
    },
    {
      resource: 'CPU Load Average (1m/5m/15m)',
      reading: `${load1.toFixed(2)} / ${load5.toFixed(2)} / ${load15.toFixed(2)} (${cpuCores} cores)`,
      status: load1 > cpuCores * 1.5 ? 'ALERT: CPU SATURATION' : 'HEALTHY',
    },
    {
      resource: 'Active OS Processes',
      reading: `${procCount} processes`,
      status: parseInt(procCount, 10) > 500 ? 'ALERT: PROCESS SPIKE' : 'HEALTHY',
    },
    {
      resource: 'Root Filesystem Disk',
      reading: `${diskUsedPct} used`,
      status: parseInt(diskUsedPct, 10) > 90 ? 'ALERT: DISK FULL RISK' : 'HEALTHY',
    },
  ];

  console.log('Auditing Host Availability & Resource Exhaustion Posture:\n');
  console.table(metrics);
}

auditSystemResources();
