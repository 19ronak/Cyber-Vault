import crypto from 'node:crypto';
import fs from 'node:fs';

export interface FileHashesAndEntropy {
  sha256: string;
  sha1: string;
  md5: string;
  entropy: number;
}

export function computeHashesAndEntropy(filePath: string): FileHashesAndEntropy {
  const buf = fs.readFileSync(filePath);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const sha1 = crypto.createHash('sha1').update(buf).digest('hex');
  const md5 = crypto.createHash('md5').update(buf).digest('hex');

  if (buf.length === 0) {
    return { sha256, sha1, md5, entropy: 0 };
  }

  const freq = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    freq[buf[i]]++;
  }

  let entropy = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    if (freq[i] === 0) continue;
    const p = freq[i] / len;
    entropy -= p * Math.log2(p);
  }

  return {
    sha256,
    sha1,
    md5,
    entropy: Math.round(entropy * 1000) / 1000,
  };
}
