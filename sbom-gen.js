const fs = require('fs');
const path = require('path');

const IGNORE_DIRS = new Set(['node_modules', '.git', '.venv', 'venv', 'dist', 'build', 'release']);
const components = [];

function collectPackages(dirPath) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) collectPackages(fullPath);
    } else if (entry.name === 'package.json') {
      try {
        const pkg = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
        const projectName = pkg.name || path.basename(path.dirname(fullPath));
        const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };

        for (const [depName, version] of Object.entries(allDeps)) {
          let license = 'UNKNOWN';
          const depPkgPath = path.join(path.dirname(fullPath), 'node_modules', depName, 'package.json');
          if (fs.existsSync(depPkgPath)) {
            const depMeta = JSON.parse(fs.readFileSync(depPkgPath, 'utf8'));
            license = typeof depMeta.license === 'string' ? depMeta.license : (depMeta.license?.type || 'UNKNOWN');
          }

          const licenseRisk = /GPL/i.test(license) ? 'COPYLEFT_REVIEW' : (license === 'UNKNOWN' ? 'UNVERIFIED' : 'PERMISSIVE_OK');
          components.push({
            project: projectName,
            component: depName,
            version,
            license,
            risk: licenseRisk,
          });
        }
      } catch {
        // Skip invalid package.json
      }
    }
  }
}

const targetDir = process.argv[2] || path.resolve(process.env.HOME, 'projects');
console.log(`Generating Software Bill of Materials (SBOM) for: ${targetDir}\n`);
collectPackages(targetDir);

const sbomDoc = {
  bomFormat: 'Whitehat-SBOM',
  specVersion: '1.0',
  generatedAt: new Date().toISOString(),
  totalComponents: components.length,
  components,
};

fs.writeFileSync('sbom-inventory.json', JSON.stringify(sbomDoc, null, 2), 'utf8');
console.log(`Exported ${components.length} components to sbom-inventory.json\n`);
console.table(components.slice(0, 15));
