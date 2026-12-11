const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const IGNORE_DIRS = new Set(['node_modules', '.git', '.venv', 'venv', 'dist', 'build', 'release']);
const findings = [];

function scanDependencies(dirPath) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);

    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) {
        scanDependencies(fullPath);
      }
    } else if (entry.name === 'package.json') {
      const relPath = path.relative(process.cwd(), fullPath);
      try {
        const pkg = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
        const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };

        for (const [dep, ver] of Object.entries(allDeps)) {
          if (ver === '*' || ver === 'latest' || ver.startsWith('http://')) {
            findings.push({
              project: relPath,
              package: dep,
              severity: 'HIGH',
              issue: `Unpinned or insecure version spec (${ver})`,
            });
          }
        }

        const projectDir = path.dirname(fullPath);
        if (fs.existsSync(path.join(projectDir, 'package-lock.json'))) {
          try {
            execSync('npm audit --json', { cwd: projectDir, stdio: 'pipe' });
          } catch (err) {
            if (err.stdout) {
              const auditData = JSON.parse(err.stdout.toString());
              const vulns = auditData.vulnerabilities || {};
              for (const [pkgName, info] of Object.entries(vulns)) {
                if (info.severity === 'high' || info.severity === 'critical') {
                  const title = Array.isArray(info.via) && info.via[0]?.title ? info.via[0].title : 'Advisory';
                  findings.push({
                    project: relPath,
                    package: pkgName,
                    severity: info.severity.toUpperCase(),
                    issue: `Known CVE (${title})`,
                  });
                }
              }
            }
          }
        }
      } catch {
        // Skip malformed package.json
      }
    }
  }
}

const targetDir = process.argv[2] || process.cwd();
console.log(`Auditing supply-chain dependencies in: ${targetDir}\n`);
scanDependencies(targetDir);

if (findings.length === 0) {
  console.log('Clean! No unpinned packages or high/critical CVEs found.');
} else {
  console.table(findings);
}
