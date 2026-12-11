const tls = require('tls');

function auditTls(hostname, port = 443) {
  console.log(`Auditing TLS/SSL certificate & protocol on ${hostname}:${port}...\n`);

  const socket = tls.connect(
    { host: hostname, port, servername: hostname, rejectUnauthorized: false, timeout: 5000 },
    () => {
      const cert = socket.getPeerCertificate();
      const protocol = socket.getProtocol();
      const cipher = socket.getCipher();
      const authorized = socket.authorized;

      const validTo = new Date(cert.valid_to);
      const daysRemaining = Math.floor((validTo - Date.now()) / (1000 * 60 * 60 * 24));

      const summary = [
        { check: 'Protocol Version', value: protocol, status: protocol === 'TLSv1.3' || protocol === 'TLSv1.2' ? 'OK' : 'WEAK' },
        { check: 'Cipher Suite', value: cipher?.name || 'Unknown', status: 'INFO' },
        { check: 'Chain Trusted', value: String(authorized), status: authorized ? 'VALID' : `UNTRUSTED (${socket.authorizationError})` },
        { check: 'Subject CN', value: cert.subject?.CN || 'N/A', status: 'INFO' },
        { check: 'Issuer', value: cert.issuer?.O || cert.issuer?.CN || 'N/A', status: 'INFO' },
        { check: 'Days Until Expiry', value: `${daysRemaining} days (${cert.valid_to})`, status: daysRemaining < 30 ? 'WARNING' : 'OK' },
      ];

      console.table(summary);
      socket.end();
    }
  );

  socket.on('error', (err) => {
    console.error(`TLS connection error: ${err.message}`);
  });
}

const targetHost = process.argv[2] || 'example.com';
const targetPort = parseInt(process.argv[3] || '443', 10);
auditTls(targetHost, targetPort);
