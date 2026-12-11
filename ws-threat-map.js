const http = require('http');
const crypto = require('crypto');
const { execSync } = require('child_process');

const PORT = 4007;
const HOST = '127.0.0.1';
const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const sockets = new Set();

function encodeWsFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  const len = payload.length;
  if (len < 126) {
    return Buffer.concat([Buffer.from([0x81, len]), payload]);
  }
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(len, 2);
  return Buffer.concat([header, payload]);
}

function broadcast(obj) {
  const frame = encodeWsFrame(JSON.stringify(obj));
  for (const sock of sockets) {
    if (!sock.destroyed) sock.write(frame);
  }
}

function getActiveSockets() {
  try {
    const lines = execSync('ss -tulnp', { encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] })
      .split('\n')
      .slice(1)
      .filter(Boolean);

    return lines.map((line) => {
      const parts = line.trim().split(/\s+/);
      const proto = (parts[0] || '').toUpperCase();
      const local = parts[4] || '';
      const idx = local.lastIndexOf(':');
      const bind = local.slice(0, idx);
      const port = local.slice(idx + 1);
      const procMatch = (parts.slice(6).join(' ') || '').match(/\("([^"]+)"/);
      const exposed = bind === '0.0.0.0' || bind === '*' || bind === '[::]' || bind === '::';
      return { key: `${proto}:${bind}:${port}`, proto, bind, port, proc: procMatch ? procMatch[1] : 'system', exposed };
    });
  } catch {
    return [];
  }
}

let previousKeys = new Set(getActiveSockets().map((s) => s.key));

setInterval(() => {
  const current = getActiveSockets();
  const currentKeys = new Set(current.map((s) => s.key));

  const opened = current.filter((s) => !previousKeys.has(s.key));
  const closed = Array.from(previousKeys).filter((k) => !currentKeys.has(k));
  previousKeys = currentKeys;

  broadcast({
    type: 'SNAPSHOT',
    ts: new Date().toISOString(),
    sockets: current,
    opened,
    closed,
  });
}, 2000);

const HTML = `<!DOCTYPE html>
<html><head><title>WebSocket Live Port & Threat Map</title>
<style>
  body { font-family: monospace; background: #0d1117; color: #c9d1d9; padding: 24px; }
  h1 { color: #58a6ff; margin-bottom: 4px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 12px; font-weight: bold; }
  .safe { background: #238636; color: #fff; }
  .warn { background: #da3633; color: #fff; }
  table { width: 100%; border-collapse: collapse; margin-top: 16px; background: #161b22; }
  th, td { border: 1px solid #30363d; padding: 8px 12px; text-align: left; }
  th { color: #58a6ff; }
  #events { margin-top: 16px; background: #161b22; border: 1px solid #30363d; padding: 12px; min-height: 80px; color: #f0883e; }
</style></head>
<body>
  <h1>RFC 6455 WebSocket Live Port & Socket Watcher</h1>
  <p id="status">Connecting to ws://127.0.0.1:${PORT}...</p>
  <table>
    <thead><tr><th>Protocol</th><th>Bind Address</th><th>Port</th><th>Process</th><th>Exposure</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
  <div id="events">Waiting for live port open/close transitions...</div>
  <script>
    const ws = new WebSocket('ws://127.0.0.1:${PORT}');
    ws.onopen = () => { document.getElementById('status').textContent = 'Connected via raw RFC 6455 WebSocket (2s kernel poll)'; };
    ws.onmessage = (e) => {
      const data = JSON.parse(e.data);
      document.getElementById('rows').innerHTML = data.sockets.map(s =>
        '<tr><td>' + s.proto + '</td><td>' + s.bind + '</td><td>' + s.port + '</td><td>' + s.proc + '</td><td><span class="badge ' + (s.exposed ? 'warn' : 'safe') + '">' + (s.exposed ? 'PUBLIC' : 'LOCALHOST') + '</span></td></tr>'
      ).join('');
      const ev = document.getElementById('events');
      data.opened.forEach(o => { ev.innerHTML = '<div>[' + data.ts + '] OPENED: ' + o.key + ' (' + o.proc + ')</div>' + ev.innerHTML; });
      data.closed.forEach(c => { ev.innerHTML = '<div>[' + data.ts + '] CLOSED: ' + c + '</div>' + ev.innerHTML; });
    };
  </script>
</body></html>`;

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(HTML);
});

server.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  if (!key) return socket.destroy();

  const accept = crypto.createHash('sha1').update(key + WS_MAGIC).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );

  sockets.add(socket);
  socket.write(encodeWsFrame(JSON.stringify({ type: 'SNAPSHOT', ts: new Date().toISOString(), sockets: getActiveSockets(), opened: [], closed: [] })));
  socket.on('close', () => sockets.delete(socket));
  socket.on('error', () => sockets.delete(socket));
});

server.listen(PORT, HOST, () => {
  console.log(`WebSocket Threat Map active at http://${HOST}:${PORT}`);
});
