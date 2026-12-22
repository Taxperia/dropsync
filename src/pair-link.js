"use strict";
const { isPrivateIpv4 } = require("./peer-address");

// The QR code carries what a person would otherwise type: who to pair with, where to
// find that device and the single-use code. It holds no key and expires with the code.
function createPairLink({ deviceId, code, addresses, port }) {
  const targets = addresses.filter(isPrivateIpv4).sort((left, right) => Number(left.startsWith("100.")) - Number(right.startsWith("100."))).slice(0, 5);
  if (!targets.length) return null;
  return `dropsync://pair?v=1&i=${deviceId}&c=${code}&a=${targets.map((address) => `${address}:${port}`).join(",")}`;
}

function parsePairLink(value) {
  const invalid = () => Object.assign(new Error("This is not a DropSync pairing code"), { statusCode: 400 });
  if (typeof value !== "string" || value.length > 400) throw invalid();
  const match = value.match(/^dropsync:\/\/pair\?v=1&i=([a-f0-9]{32})&c=(\d{6})&a=([\d.:,]+)$/);
  if (!match) throw invalid();
  const targets = match[3].split(",").map((entry) => {
    const [host, port, extra] = entry.split(":");
    if (extra !== undefined || !isPrivateIpv4(host) || !/^\d{1,5}$/.test(port || "") || Number(port) < 1 || Number(port) > 65535) throw invalid();
    return { host, port: Number(port) };
  });
  if (targets.length > 5) throw invalid();
  return { deviceId: match[1], code: match[2], targets };
}

module.exports = { createPairLink, parsePairLink };
