const { spawn } = require('child_process');
const readline = require('readline');
const fs = require('fs');
const path = require('path');

const HISTORY_PATTERNS = [
  { name: 'AWS Access Key', regex: /AKIA[0-9A-Z]{16}/ },
  { name: 'Private Key Block', regex: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: 'GitHub PAT', regex: /ghp_[A-Za-z0-9]{36}/ },
  { name: 'Hardcoded Secret/Token', regex: /(api[_-]?key|secret|token|password)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]/i },
];

function scanRepoHistory(repoDir) {
  if (!fs.existsSync(path.join(repoDir, '.git'))) {
    console.error(`Not a Git repository: ${repoDir}`);
    process.exit(1);
  }

  console.log(`Streaming Git commit history in: ${repoDir}\n`);

  const git = spawn('git', ['log', '-p', '--all', '-n', '100', '--', '.', ':(exclude)*lock*', ':(exclude)*.min.js'], {
    cwd: repoDir,
  });

  const rl = readline.createInterface({ input: git.stdout, crlfDelay: Infinity });

  let currentCommit = 'UNKNOWN';
  let currentFile = 'UNKNOWN';
  const findings = [];

  rl.on('line', (line) => {
    if (line.startsWith('commit ')) {
      currentCommit = line.slice(7, 15);
    } else if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6);
    } else if (line.startsWith('+') && !line.startsWith('+++')) {
      const addedCode = line.slice(1);
      if (/your[-_]api[-_]key|example|placeholder|xxxxxx/i.test(addedCode)) return;

      for (const pat of HISTORY_PATTERNS) {
        if (pat.regex.test(addedCode)) {
          findings.push({
            commit: currentCommit,
            file: currentFile,
            type: pat.name,
            snippet: addedCode.trim().slice(0, 45) + '...',
          });
        }
      }
    }
  });

  rl.on('close', () => {
    if (findings.length === 0) {
      console.log('Clean! No leaked secrets detected in the last 100 commits.');
    } else {
      console.table(findings);
    }
  });
}

const targetRepo = process.argv[2] || process.cwd();
scanRepoHistory(targetRepo);
