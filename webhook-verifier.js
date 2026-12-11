const crypto = require('crypto');

function signWebhookPayload(rawBody, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const signedContent = `${timestampSec}.${rawBody}`;
  const hmac = crypto.createHmac('sha256', secret).update(signedContent).digest('hex');
  return { timestamp: String(timestampSec), signature: `sha256=${hmac}` };
}

function verifyWebhookSignature(rawBody, signatureHeader, timestampHeader, secret, maxSkewSec = 300) {
  if (!signatureHeader || !timestampHeader) {
    return { valid: false, reason: 'MISSING_HEADERS' };
  }

  const ts = parseInt(timestampHeader, 10);
  const ageSec = Math.abs(Math.floor(Date.now() / 1000) - ts);
  if (Number.isNaN(ts) || ageSec > maxSkewSec) {
    return { valid: false, reason: `REPLAY_WINDOW_EXCEEDED (${ageSec}s old)` };
  }

  const expected = signWebhookPayload(rawBody, secret, ts).signature;
  const a = Buffer.from(signatureHeader);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'INVALID_HMAC_SIGNATURE' };
  }

  return { valid: true, reason: 'VERIFIED' };
}

if (require.main === module) {
  const secret = 'whsec_example_demo_key';
  const payload = JSON.stringify({ event: 'deployment.succeeded', repo: 'whitehat-auditor' });
  const { timestamp, signature } = signWebhookPayload(payload, secret);
  const stale = signWebhookPayload(payload, secret, Math.floor(Date.now() / 1000) - 600);

  console.table([
    { scenario: 'Valid Fresh Webhook', ...verifyWebhookSignature(payload, signature, timestamp, secret) },
    { scenario: 'Tampered Body Payload', ...verifyWebhookSignature(payload + ' ', signature, timestamp, secret) },
    { scenario: 'Replayed Old Webhook (10m)', ...verifyWebhookSignature(payload, stale.signature, stale.timestamp, secret) },
  ]);
}

module.exports = { signWebhookPayload, verifyWebhookSignature };
