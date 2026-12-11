const http = require('http');
const fs = require('fs');

const PORT = 4006;
const HOST = '127.0.0.1';
const WATCH_LOGS = ['realtime-alerts.log', 'proxy-waf.log', 'honeypot-intrusion.log'];

const clients = new Set();
const fileOffsets = {};

for (const file of WATCH_LOGS) {
  if (!fs.existsSync(file)) fs.writeFileSync(file, '', 'utf8');
  fileOffsets[file] = fs.statSync(file).size;

  fs.watchFile(file, { interval: 500 }, (curr) => {
    if (curr.size > fileOffsets[file]) {
      const stream = fs.createReadStream(file, { start: fileOffsets[file], end: curr.size - 1, encoding: 'utf8' });
      let chunk = '';
      stream.on('data', (d) => { chunk += d; });
      stream.on('end', () => {
        fileOffsets[file] = curr.size;
        chunk.split('\n').filter(Boolean).forEach((line) => {
          const payload = JSON.stringify({ source: file, line, ts: new Date().toISOString() });
          for (const res of clients) {
            res.write(`data: ${payload}\n\n`);
          }
        });
      });
    }
  });
}

const HTML = `<!DOCTYPE html>
<html><head><title>Live SOC Alert Stream</title>
<style>
  body { font-family: monospace; background: #0d1117; color: #7ee787; padding: 24px; }
  h1 { color: #58a6ff; }
  .alert { background: #161b22; border-left: 4px solid #f85149; padding: 10px; margin: 8px 0; }
</style></head>
<body>
  <h1>Live SOC Intrusion & FIM Alert Feed (SSE)</h1>
  <p>Streaming real-time events from realtime-alerts.log, proxy-waf.log, and honeypot-intrusion.log...</p>
  <div id="feed"></div>
  <script>
    const es = new EventSource('/stream');
    es.onmessage = (e) => {
      const msg = JSON.parse(e.data);
      const div = document.createElement('div');
      div.className = 'alert';
      div.textContent = '[' + msg.source + '] ' + msg.line;
      document.getElementById('feed').prepend(div);
    };
  </script>
</body></html>`;

http.createServer((req, res) => {
  if (req.url === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(HTML);
  } else if (req.url === '/stream') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    res.write(':\n\n');
    clients.add(res);
    req.on('close', () => clients.delete(res));
  } else {
    res.writeHead(404);
    res.end();
  }
}).listen(PORT, HOST, () => {
  console.log(`Live SSE Alert Stream active at http://${HOST}:${PORT}`);
});
