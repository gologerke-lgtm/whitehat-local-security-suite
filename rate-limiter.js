class SlidingWindowShield {
  constructor({ windowMs = 10000, maxRequests = 5, banDurationMs = 30000 } = {}) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    this.banDurationMs = banDurationMs;
    this.requests = new Map();
    this.bannedUntil = new Map();
  }

  check(ip) {
    const now = Date.now();

    // 1. Check active temporary ban
    if (this.bannedUntil.has(ip)) {
      const expiry = this.bannedUntil.get(ip);
      if (now < expiry) {
        return { allowed: false, status: 429, remaining: 0, retryAfterSec: Math.ceil((expiry - now) / 1000), reason: 'TEMP_BAN_ACTIVE' };
      }
      this.bannedUntil.delete(ip);
    }

    // 2. Prune timestamps outside sliding window
    const history = (this.requests.get(ip) || []).filter((ts) => now - ts < this.windowMs);
    history.push(now);
    this.requests.set(ip, history);

    if (history.length > this.maxRequests) {
      this.bannedUntil.set(ip, now + this.banDurationMs);
      return { allowed: false, status: 429, remaining: 0, retryAfterSec: Math.ceil(this.banDurationMs / 1000), reason: 'RATE_LIMIT_EXCEEDED' };
    }

    return { allowed: true, status: 200, remaining: this.maxRequests - history.length, retryAfterSec: 0, reason: 'OK' };
  }
}

// Self-test simulation when executed directly: node rate-limiter.js
if (require.main === module) {
  const shield = new SlidingWindowShield({ windowMs: 10000, maxRequests: 4, banDurationMs: 30000 });
  const simResults = [];

  for (let i = 1; i <= 6; i++) {
    const res = shield.check('10.0.0.99');
    simResults.push({ request: `#${i}`, clientIp: '10.0.0.99', ...res });
  }

  console.log('Simulating 6 rapid API requests from 10.0.0.99 (limit: 4 per 10s):\n');
  console.table(simResults);
}

module.exports = { SlidingWindowShield };
