const fs = require('fs');
const path = require('path');

const YARA_RULES = [
  {
    name: 'EICAR_Antivirus_Test_Signature',
    severity: 'CRITICAL',
    hexPattern: '58354f2150254041505b345c505a58353428505e2937434329377d244549434152',
    description: 'Standard EICAR malware test signature detected',
  },
  {
    name: 'Linux_ELF_Executable_Header',
    severity: 'HIGH',
    hexPattern: '7f454c46',
    description: 'Compiled Linux ELF binary header detected',
  },
  {
    name: 'Windows_PE_MZ_Executable_Header',
    severity: 'HIGH',
    hexPattern: '4d5a9000',
    description: 'Compiled Windows PE/EXE binary header detected',
  },
  {
    name: 'UPX_Packed_Binary_Signature',
    severity: 'MEDIUM',
    hexPattern: '55505821',
    description: 'UPX executable packer signature (often used to obfuscate binaries)',
  },
];

const IGNORE_DIRS = new Set(['node_modules', '.git', '.venv', 'venv', 'release', 'dist']);
const hits = [];

function scanBinaryFile(filePath) {
  try {
    const stats = fs.statSync(filePath);
    if (!stats.isFile() || stats.size === 0 || stats.size > 5 * 1024 * 1024) return;

    const fd = fs.openSync(filePath, 'r'); const buf = Buffer.alloc(Math.min(stats.size, 65536)); fs.readSync(fd, buf, 0, buf.length, 0); fs.closeSync(fd);
    const hex = buf.toString('hex');

    for (const rule of YARA_RULES) {
      const offset = hex.indexOf(rule.hexPattern);
      if (offset !== -1) {
        hits.push({
          file: path.relative(process.cwd(), filePath),
          rule: rule.name,
          severity: rule.severity,
          byteOffset: `0x${(offset / 2).toString(16)}`,
          description: rule.description,
        });
      }
    }
  } catch {
    // Skip unreadable files
  }
}

function walk(dirPath) {
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) walk(full);
    } else {
      scanBinaryFile(full);
    }
  }
}

const target = process.argv[2] || process.cwd();
console.log(`Scanning raw binary byte signatures (YARA rules) in: ${target}\n`);
walk(target);

if (hits.length === 0) {
  console.log('Clean! Zero YARA binary signatures matched.');
} else {
  console.table(hits);
}
