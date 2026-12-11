const TARGET_BRANDS = ['github.com', 'google.com', 'binance.com', 'solana.com', 'deriv.com', 'microsoft.com'];
const RISKY_TLDS = new Set(['.tk', '.ml', '.ga', '.cf', '.gq', '.zip', '.mov']);

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[a.length][b.length];
}

function inspectUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  const host = parsed.hostname.toLowerCase();
  const flags = [];

  if (parsed.username || rawUrl.includes('@')) {
    flags.push('AT_SYMBOL_MASKING');
  }
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) {
    flags.push('RAW_IP_HOST');
  }
  if (host.includes('xn--')) {
    flags.push('IDN_HOMOGRAPH_PUNYCODE');
  }
  for (const tld of RISKY_TLDS) {
    if (host.endsWith(tld)) flags.push(`HIGH_RISK_TLD (${tld})`);
  }

  const rootDomain = host.split('.').slice(-2).join('.');
  for (const brand of TARGET_BRANDS) {
    if (rootDomain !== brand && levenshtein(rootDomain, brand) <= 2) {
      flags.push(`TYPOSQUAT_OF_${brand.toUpperCase()}`);
    }
  }

  return {
    url: rawUrl.slice(0, 42) + (rawUrl.length > 42 ? '...' : ''),
    hostname: host,
    risk: flags.length > 0 ? 'PHISHING_SUSPECT' : 'CLEAN',
    indicators: flags.join(', ') || 'None',
  };
}

if (require.main === module) {
  const samples = process.argv.slice(2).length > 0
    ? process.argv.slice(2)
    : [
        'https://github.com',
        'https://githuh.com',
        'https://xn--gthub-8va.com',
        'https://evil-login.tk',
        'http://185.220.101',
      ];

  console.log('Analyzing URLs for Homograph, Typosquatting & Phishing Indicators:\n');
  console.table(samples.map(inspectUrl));
}

module.exports = { inspectUrl, levenshtein };
