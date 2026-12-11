const fs = require('fs');
const path = require('path');

const PNG_IEND = Buffer.from('49454e44ae426082', 'hex');
const JPEG_EOI = Buffer.from('ffd9', 'hex');

function inspectImageTrailingData(filePath) {
  const buf = fs.readFileSync(filePath);
  const ext = path.extname(filePath).toLowerCase();

  if (ext === '.png') {
    const idx = buf.indexOf(PNG_IEND);
    if (idx === -1) return { file: filePath, format: 'PNG', status: 'CORRUPT_NO_IEND', trailingBytes: 0 };
    const expectedEnd = idx + PNG_IEND.length;
    const trailing = buf.length - expectedEnd;
    return {
      file: filePath,
      format: 'PNG',
      status: trailing > 0 ? 'ALERT: HIDDEN TRAILING DATA' : 'CLEAN',
      trailingBytes: trailing,
    };
  }

  if (ext === '.jpg' || ext === '.jpeg') {
    const idx = buf.lastIndexOf(JPEG_EOI);
    if (idx === -1) return { file: filePath, format: 'JPEG', status: 'CORRUPT_NO_EOI', trailingBytes: 0 };
    const expectedEnd = idx + JPEG_EOI.length;
    const trailing = buf.length - expectedEnd;
    return {
      file: filePath,
      format: 'JPEG',
      status: trailing > 0 ? 'ALERT: HIDDEN TRAILING DATA' : 'CLEAN',
      trailingBytes: trailing,
    };
  }

  return { file: filePath, format: 'UNSUPPORTED', status: 'SKIPPED', trailingBytes: 0 };
}

// Self-test with a clean minimal PNG vs. a steganographic PNG carrying hidden appended data
if (require.main === module) {
  const cleanPng = Buffer.concat([Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'), PNG_IEND]);
  const stegoPng = Buffer.concat([cleanPng, Buffer.from('HIDDEN_REVERSE_SHELL_PAYLOAD_DATA')]);

  fs.writeFileSync('test-clean.png', cleanPng);
  fs.writeFileSync('test-stego.png', stegoPng);

  console.log('Running Digital Forensics Steganography & Trailing-Byte Audit:\n');
  console.table([inspectImageTrailingData('test-clean.png'), inspectImageTrailingData('test-stego.png')]);

  fs.unlinkSync('test-clean.png');
  fs.unlinkSync('test-stego.png');
}

module.exports = { inspectImageTrailingData };
