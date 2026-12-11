const http = require('http');
const fs = require('fs');
const { detectInjection } = require('./input-guard');

const LISTEN_PORT = 4005;
const TARGET_HOST = '127.0.0.1';
const TARGET_PORT = 4000;
const LOG_FILE = 'proxy-waf.log';

const proxy = http.createServer((clientReq, clientRes) => {
  const decodedUrl = decodeURIComponent(clientReq.url || '/');
  const urlCheck = detectInjection(decodedUrl);

  if (!urlCheck.safe) {
    const alert = `[${new Date().toISOString()}] [WAF_BLOCK] ${clientReq.socket.remoteAddress} ${clientReq.method} ${decodedUrl} -> ${urlCheck.flags.join(',')}`;
    console.log(alert);
    fs.appendFileSync(LOG_FILE, alert + '\n', 'utf8');

    clientRes.writeHead(403, { 'Content-Type': 'application/json' });
    return clientRes.end(JSON.stringify({ blocked: true, reason: 'Malicious payload detected by Local WAF Proxy', flags: urlCheck.flags }));
  }

  const forwardReq = http.request(
    {
      hostname: TARGET_HOST,
      port: TARGET_PORT,
      path: clientReq.url,
      method: clientReq.method,
      headers: clientReq.headers,
    },
    (targetRes) => {
      clientRes.writeHead(targetRes.statusCode, targetRes.headers);
      targetRes.pipe(clientRes, { end: true });
    }
  );

  forwardReq.on('error', (err) => {
    clientRes.writeHead(502, { 'Content-Type': 'application/json' });
    clientRes.end(JSON.stringify({ error: 'Upstream unavailable', details: err.message }));
  });

  clientReq.pipe(forwardReq, { end: true });
});

proxy.listen(LISTEN_PORT, '127.0.0.1', () => {
  console.log(`Local WAF Proxy Inspector active on http://127.0.0.1:${LISTEN_PORT} -> forwarding to http://${TARGET_HOST}:${TARGET_PORT}`);
});
