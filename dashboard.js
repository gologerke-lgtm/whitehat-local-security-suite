const http = require('http');
const { exec } = require('child_process');
const path = require('path');

const PORT = 4000;
const HOST = '127.0.0.1';
const PROJECTS_DIR = path.resolve(process.env.HOME, 'projects');

const TASKS = {
  ports: { label: '1. Port & Exposure Scan (1-9000)', cmd: 'node scanner.js --start 1 --end 9000' },
  secrets: { label: '2. Secret & .env Leak Scan', cmd: `node secret-scanner.js "${PROJECTS_DIR}"` },
  logs: { label: '3. Access Log Intrusion Audit', cmd: 'node log-analyzer.js sample-access.log' },
  deps: { label: '4. Dependency & CVE Audit', cmd: `node dep-auditor.js "${PROJECTS_DIR}"` },
  fim: { label: '5. SHA-256 File Integrity Verify', cmd: 'node fim-monitor.js verify' },
  jwt: { label: '6. JWT Token Weak-Secret Audit', cmd: 'node jwt-auditor.js' },
  tls: { label: '7. TLS/SSL Certificate Check', cmd: 'node tls-auditor.js example.com' },
  firewall: { label: '8. Socket & Firewall Posture', cmd: 'node firewall-auditor.js' },
  dns: { label: '9. DNS Spoofing (SPF/DMARC)', cmd: 'node dns-auditor.js github.com' },
  docker: { label: '10. Docker & Container Audit', cmd: `node docker-auditor.js "${PROJECTS_DIR}"` },
  ioc: { label: '11. Threat Intel IOC Correlation', cmd: 'node ioc-matcher.js' },
  ssh: { label: '12. SSH & Key Permission Audit', cmd: 'node ssh-auditor.js' },
  net: { label: '13. Kernel Bandwidth Monitor', cmd: 'node net-monitor.js' },
  tests: { label: '14. Run Unit Test Suite', cmd: 'node --test suite.test.js' },
};

const HTML_UI = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Whitehat Local SOC Dashboard</title>
  <style>
    body { font-family: system-ui, monospace; background: #0d1117; color: #c9d1d9; margin: 0; padding: 24px; }
    h1 { color: #58a6ff; margin-bottom: 6px; }
    p { color: #8b949e; margin-top: 0; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 10px; margin: 20px 0; }
    button { background: #21262d; color: #58a6ff; border: 1px solid #30363d; padding: 10px 14px; border-radius: 6px; cursor: pointer; font-weight: 600; text-align: left; }
    button:hover { background: #30363d; border-color: #58a6ff; }
    button:disabled { opacity: 0.5; cursor: wait; }
    pre { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; overflow-x: auto; min-height: 320px; color: #7ee787; line-height: 1.45; }
  </style>
</head>
<body>
  <h1>Whitehat Local Security Operations Center</h1>
  <p>Bound strictly to 127.0.0.1:${PORT} | Target: ${PROJECTS_DIR} | 14 Live Web Modules</p>
  <div class="grid">
    ${Object.entries(TASKS).map(([key, t]) => `<button onclick="runTask('${key}', this)">${t.label}</button>`).join('')}
  </div>
  <pre id="output">Select any of the 14 security modules above to execute a live audit...</pre>
  <script>
    async function runTask(task, btn) {
      const out = document.getElementById('output');
      document.querySelectorAll('button').forEach(b => b.disabled = true);
      out.textContent = 'Running ' + btn.textContent + '...\\n';
      try {
        const res = await fetch('/run?task=' + task);
        const data = await res.json();
        out.textContent = data.output;
      } catch (err) {
        out.textContent = 'Error: ' + err.message;
      } finally {
        document.querySelectorAll('button').forEach(b => b.disabled = false);
      }
    }
  </script>
</body>
</html>`;

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${HOST}:${PORT}`);

  res.setHeader('Content-Security-Policy', "default-src 'self' 'unsafe-inline'");
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');

  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(HTML_UI);
  } else if (url.pathname === '/run') {
    const taskKey = url.searchParams.get('task');
    const task = TASKS[taskKey];
    if (!task) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ output: 'Invalid task' }));
    }
    exec(task.cmd, { maxBuffer: 1024 * 1024 * 5 }, (err, stdout, stderr) => {
      const combined = (stdout || '') + (stderr || '') || (err ? err.message : 'Done.');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ output: combined }));
    });
  } else {
    res.writeHead(404);
    res.end('Not found');
  }
});

server.listen(PORT, HOST, () => {
  console.log(`SOC Web Dashboard running securely at http://${HOST}:${PORT}`);
});
