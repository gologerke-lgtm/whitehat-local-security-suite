const net = require('net');
const fs = require('fs');

const HONEYPOT_PORT = 2222;
const HOST = '127.0.0.1';
const LOG_FILE = 'honeypot-intrusion.log';

function formatTimestamp() {
  const now = new Date();
  return now.toUTCString();
}

const server = net.createServer((socket) => {
  const remoteIp = socket.remoteAddress || '127.0.0.1';
  console.log(`[ALERT] Connection trapped from ${remoteIp} on port ${HONEYPOT_PORT}`);

  // Send a deceptive OpenSSH banner to lure automated scanners into sending payloads
  socket.write('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n');

  socket.on('data', (chunk) => {
    const payload = chunk.toString('utf8').replace(/[\r\n]+/g, ' ').trim();
    const logEntry = `${remoteIp} - - [${formatTimestamp()}] "${payload}" 401 0\n`;
    fs.appendFileSync(LOG_FILE, logEntry, 'utf8');
    console.log(`[CAPTURED PAYLOAD] ${remoteIp} -> ${payload}`);

    // Simulate authentication rejection to keep attacker probing
    socket.write('Permission denied, please try again.\r\n');
  });

  socket.on('error', () => {});
});

server.listen(HONEYPOT_PORT, HOST, () => {
  console.log(`Honeypot trap active on ${HOST}:${HONEYPOT_PORT} (logging to ${LOG_FILE})...`);
});
