// A QR code as SVG, made in the browser: the two-factor secret in it must not go to another service.
// ISO/IEC 18004: byte mode, error correction level L, versions 1 to 9 (230 bytes).

// Of version 1, 2, ...: codewords in all, error correction codewords of one block, blocks.
const VERSIONS = [
  [26, 7, 1],
  [44, 10, 1],
  [70, 15, 1],
  [100, 20, 1],
  [134, 26, 1],
  [172, 18, 2],
  [196, 20, 2],
  [242, 24, 2],
  [292, 30, 2],
];

// GF(256) with the polynomial 0x11d.
function multiply(a, b) {
  let out = 0;
  for (let bit = 7; bit >= 0; bit--) {
    out = (out << 1) ^ ((out >> 7) * 0x11d);
    out ^= ((b >> bit) & 1) * a;
  }
  return out;
}

// errorCorrection is the Reed-Solomon remainder of a block.
function errorCorrection(data, degree) {
  const divisor = new Array(degree).fill(0);
  divisor[degree - 1] = 1;
  for (let i = 0, root = 1; i < degree; i++, root = multiply(root, 2)) {
    for (let j = 0; j < degree; j++) divisor[j] = multiply(divisor[j], root) ^ (divisor[j + 1] || 0);
  }
  const rest = new Array(degree).fill(0);
  for (const byte of data) {
    const factor = byte ^ rest.shift();
    rest.push(0);
    divisor.forEach((d, i) => (rest[i] ^= multiply(d, factor)));
  }
  return rest;
}

// withRemainder appends the BCH check bits of the format (10) and version (12) fields.
function withRemainder(value, polynomial, bits) {
  let rest = value;
  for (let i = 0; i < bits; i++) rest = (rest << 1) ^ ((rest >> (bits - 1)) * polynomial);
  return (value << bits) | rest;
}

// codewords is the text with its error correction, the blocks interleaved.
function codewords(bytes, version) {
  const [total, degree, blocks] = VERSIONS[version - 1];
  const room = total - degree * blocks;
  // Mode 4 (bytes) and the length take 12 bits, the end mark 4: every byte is shifted by half of one.
  const nibbles = [4, bytes.length >> 4, bytes.length & 15, ...bytes.flatMap((b) => [b >> 4, b & 15]), 0];
  const data = [];
  for (let i = 0; i < nibbles.length; i += 2) data.push((nibbles[i] << 4) | nibbles[i + 1]);
  for (let pad = 0xec; data.length < room; pad ^= 0xec ^ 0x11) data.push(pad);
  const size = room / blocks; // the same for every block of these versions
  const parts = Array.from({ length: blocks }, (_, i) => data.slice(i * size, (i + 1) * size));
  const checks = parts.map((part) => errorCorrection(part, degree));
  const out = [];
  for (let i = 0; i < size; i++) parts.forEach((part) => out.push(part[i]));
  for (let i = 0; i < degree; i++) checks.forEach((check) => out.push(check[i]));
  return out;
}

// qrModules returns the rows of the code, true for a dark square.
export function qrModules(text) {
  const bytes = [...new TextEncoder().encode(text)];
  const version = VERSIONS.findIndex(([total, degree, blocks]) => bytes.length + 2 <= total - degree * blocks) + 1;
  if (!version) throw new Error('The text is too long for a QR code.');
  const size = version * 4 + 17;
  const rows = Array.from({ length: size }, () => new Array(size).fill(false));
  const fixed = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x, y, dark) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    rows[y][x] = !!dark;
    fixed[y][x] = true;
  };
  for (let i = 0; i < size; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  const square = (cx, cy, reach, light) => {
    for (let dy = -reach; dy <= reach; dy++) {
      for (let dx = -reach; dx <= reach; dx++) {
        set(cx + dx, cy + dy, !light.includes(Math.max(Math.abs(dx), Math.abs(dy))));
      }
    }
  };
  if (version > 1) {
    const last = size - 7;
    const at = version > 6 ? [6, (6 + last) / 2, last] : [6, last];
    for (const x of at) {
      for (const y of at) {
        if ((x === 6 && y === 6) || (x === 6 && y === last) || (x === last && y === 6)) continue;
        square(x, y, 2, [1]);
      }
    }
  }
  square(3, 3, 4, [2, 4]);
  square(size - 4, 3, 4, [2, 4]);
  square(3, size - 4, 4, [2, 4]);
  // Level L is 1, mask 0.
  // shortcut: always mask 0, not the best of the eight; choose by penalty if a phone cannot read a code.
  const format = withRemainder(1 << 3, 0x537, 10) ^ 0x5412;
  for (let i = 0; i < 15; i++) {
    const dark = (format >> i) & 1;
    if (i < 8) set(size - 1 - i, 8, dark);
    else set(8, size - 15 + i, dark);
    if (i < 6) set(8, i, dark);
    else if (i < 8) set(8, i + 1, dark);
    else if (i === 8) set(7, 8, dark);
    else set(14 - i, 8, dark);
  }
  set(8, size - 8, true);
  if (version > 6) {
    const bits = withRemainder(version, 0x1f25, 12);
    for (let i = 0; i < 18; i++) {
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      set(a, b, (bits >> i) & 1);
      set(b, a, (bits >> i) & 1);
    }
  }
  const words = codewords(bytes, version);
  let bit = 0;
  for (let right = size - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const y = up ? size - 1 - step : step;
      for (const x of [right, right - 1]) {
        if (fixed[y][x]) continue;
        const value = bit < words.length * 8 ? (words[bit >> 3] >> (7 - (bit & 7))) & 1 : 0;
        rows[y][x] = !!(value ^ ((x + y) % 2 === 0));
        bit++;
      }
    }
  }
  return rows;
}

// qrSVG draws it dark on white in every design: many apps do not read a light code on a dark page.
export function qrSVG(text, label) {
  const rows = qrModules(text);
  const side = rows.length + 8;
  const path = rows.flatMap((row, y) => row.map((dark, x) => (dark ? `M${x + 4} ${y + 4}h1v1h-1z` : ''))).join('');
  return `<svg role="img" aria-label="${label}" viewBox="0 0 ${side} ${side}" width="220" height="220" shape-rendering="crispEdges" style="display:block;background:#fff;border-radius:6px"><path fill="#000" d="${path}"/></svg>`;
}
