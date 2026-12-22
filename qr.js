"use strict";
// Small QR encoder for pairing links: byte mode, error correction level M, versions 1-10.
// Written here so that no pairing code ever passes through an outside service.
(() => {
  // [error correction bytes per block, [data bytes of each block]]
  const BLOCKS = [null, [10, [16]], [16, [28]], [26, [44]], [18, [32, 32]], [24, [43, 43]], [16, [27, 27, 27, 27]], [18, [31, 31, 31, 31]],
    [22, [38, 38, 39, 39]], [22, [36, 36, 36, 37, 37]], [26, [43, 43, 43, 43, 44]]];
  const ALIGNMENT = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
  const EXP = [], LOG = [];
  for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x = x & 128 ? (x << 1) ^ 0x11d : x << 1; }
  const multiply = (a, b) => a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0;

  function errorCorrection(data, count) {
    let generator = [1];
    for (let i = 0; i < count; i++) {
      const next = new Array(generator.length + 1).fill(0);
      generator.forEach((value, index) => { next[index] ^= value; next[index + 1] ^= multiply(value, EXP[i]); });
      generator = next;
    }
    const rest = [...data, ...new Array(count).fill(0)];
    for (let i = 0; i < data.length; i++) {
      const factor = rest[i];
      if (factor) generator.forEach((value, index) => { rest[i + index] ^= multiply(value, factor); });
    }
    return rest.slice(data.length);
  }

  function codewords(bytes, version) {
    const [ecCount, blocks] = BLOCKS[version], capacity = blocks.reduce((sum, size) => sum + size, 0);
    const bits = [];
    const push = (value, length) => { for (let i = length - 1; i >= 0; i--) bits.push((value >> i) & 1); };
    push(4, 4); push(bytes.length, version < 10 ? 8 : 16); bytes.forEach((byte) => push(byte, 8));
    push(0, Math.min(4, capacity * 8 - bits.length));
    while (bits.length % 8) bits.push(0);
    const data = [];
    for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(""), 2));
    for (let i = 0; data.length < capacity; i++) data.push(i % 2 ? 0x11 : 0xec);
    let offset = 0;
    const groups = blocks.map((size) => { const part = data.slice(offset, offset + size); offset += size; return { data: part, ec: errorCorrection(part, ecCount) }; });
    const result = [];
    for (let i = 0; i < Math.max(...blocks); i++) groups.forEach((group) => { if (i < group.data.length) result.push(group.data[i]); });
    for (let i = 0; i < ecCount; i++) groups.forEach((group) => result.push(group.ec[i]));
    return result;
  }

  const MASKS = [(r, c) => (r + c) % 2, (r) => r % 2, (r, c) => c % 3, (r, c) => (r + c) % 3, (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2,
    (r, c) => (r * c) % 2 + (r * c) % 3, (r, c) => ((r * c) % 2 + (r * c) % 3) % 2, (r, c) => ((r + c) % 2 + (r * c) % 3) % 2];

  function remainder(value, generator, length) {
    let rest = value << length;
    for (let bit = 31 - Math.clz32(rest); rest && bit >= length; bit = 31 - Math.clz32(rest)) rest ^= generator << (bit - length);
    return (value << length) | rest;
  }

  function draw(version, words, mask) {
    const size = 17 + version * 4, grid = Array.from({ length: size }, () => new Array(size).fill(null));
    const set = (r, c, value) => { if (r >= 0 && c >= 0 && r < size && c < size) grid[r][c] = value ? 1 : 0; };
    for (const [top, left] of [[0, 0], [0, size - 7], [size - 7, 0]]) for (let r = -1; r <= 7; r++) for (let c = -1; c <= 7; c++) {
      const ring = Math.max(Math.abs(r - 3), Math.abs(c - 3)); set(top + r, left + c, ring !== 2 && ring !== 4);
    }
    const centers = ALIGNMENT[version], last = centers.length - 1;
    centers.forEach((row, i) => centers.forEach((column, j) => {
      if ((i === 0 && (j === 0 || j === last)) || (i === last && j === 0)) return;
      for (let r = -2; r <= 2; r++) for (let c = -2; c <= 2; c++) set(row + r, column + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
    }));
    for (let i = 8; i < size - 8; i++) { if (grid[6][i] === null) set(6, i, i % 2 === 0); if (grid[i][6] === null) set(i, 6, i % 2 === 0); }
    const format = remainder(mask, 0x537, 10) ^ 0x5412;
    for (let i = 0; i < 15; i++) {
      const bit = (format >> i) & 1;
      if (i < 6) set(i, 8, bit); else if (i < 8) set(i + 1, 8, bit); else set(size - 15 + i, 8, bit);
      if (i < 8) set(8, size - 1 - i, bit); else if (i === 8) set(8, 7, bit); else set(8, 14 - i, bit);
    }
    set(size - 8, 8, 1);
    if (version >= 7) {
      const info = remainder(version, 0x1f25, 12);
      for (let i = 0; i < 18; i++) { const bit = (info >> i) & 1, a = Math.floor(i / 3), b = size - 11 + i % 3; set(a, b, bit); set(b, a, bit); }
    }
    let index = 0;
    for (let column = size - 1, up = true; column > 0; column -= 2, up = !up) {
      if (column === 6) column--;
      for (let step = 0; step < size; step++) for (const c of [column, column - 1]) {
        const r = up ? size - 1 - step : step;
        if (grid[r][c] !== null) continue;
        const bit = index < words.length * 8 ? (words[index >> 3] >> (7 - index % 8)) & 1 : 0;
        index++;
        grid[r][c] = bit ^ (MASKS[mask](r, c) === 0 ? 1 : 0);
      }
    }
    return grid;
  }

  function penalty(grid) {
    const size = grid.length;
    let score = 0, dark = 0;
    for (const line of [...grid, ...grid.map((_, c) => grid.map((row) => row[c]))]) {
      for (const run of line.join("").match(/0+|1+/g)) if (run.length >= 5) score += run.length - 2;
      const text = line.join("");
      for (let i = 0; i + 11 <= size; i++) { const part = text.slice(i, i + 11); if (part === "10111010000" || part === "00001011101") score += 40; }
    }
    for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) {
      dark += grid[r][c];
      if (r + 1 < size && c + 1 < size && grid[r][c] === grid[r + 1][c] && grid[r][c] === grid[r][c + 1] && grid[r][c] === grid[r + 1][c + 1]) score += 3;
    }
    return score + Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;
  }

  function encode(text) {
    const bytes = [...new TextEncoder().encode(text)];
    const version = BLOCKS.findIndex((entry, index) => entry && entry[1].reduce((sum, size) => sum + size, 0) - (index < 10 ? 2 : 3) >= bytes.length);
    if (version < 1) throw new Error("Text is too long for a QR code");
    const words = codewords(bytes, version);
    return MASKS.map((_, mask) => draw(version, words, mask)).reduce((best, grid) => penalty(grid) < penalty(best) ? grid : best);
  }

  function svg(text) {
    const grid = encode(text), size = grid.length + 8, namespace = "http://www.w3.org/2000/svg";
    const image = document.createElementNS(namespace, "svg");
    image.setAttribute("viewBox", `0 0 ${size} ${size}`); image.setAttribute("shape-rendering", "crispEdges");
    const back = document.createElementNS(namespace, "path"), front = document.createElementNS(namespace, "path");
    // Always dark on white: many cameras cannot read an inverted code in the dark theme.
    back.setAttribute("fill", "#fff"); back.setAttribute("d", `M0 0h${size}v${size}H0z`);
    front.setAttribute("fill", "#000"); front.setAttribute("d", grid.map((row, r) => row.map((value, c) => value ? `M${c + 4} ${r + 4}h1v1h-1z` : "").join("")).join(""));
    image.append(back, front);
    return image;
  }

  const api = { encode, svg };
  if (typeof module !== "undefined") module.exports = api; else window.DropSyncQr = api;
})();
