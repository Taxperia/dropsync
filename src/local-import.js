"use strict";
const fs = require("node:fs");
const path = require("node:path");

// Expands files and folders chosen in Explorer into files with their folder names.
// Links are skipped, so a folder never sends something from outside itself.
function collectFiles(paths, limit) {
  const files = [];
  const add = (file, folder) => {
    if (files.length >= limit) throw new Error(`Choose up to ${limit} files at a time`);
    files.push({ path: file, name: path.basename(file), folder });
  };
  const walk = (directory, folder) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const target = path.join(directory, entry.name);
      if (entry.isDirectory()) walk(target, `${folder}/${entry.name}`);
      else if (entry.isFile()) add(target, folder);
    }
  };
  for (const item of paths) {
    if (typeof item !== "string" || !path.isAbsolute(item)) continue;
    const stat = fs.lstatSync(item);
    if (stat.isDirectory()) walk(item, path.basename(item) || "Drive");
    else if (stat.isFile()) add(item, "");
  }
  return files;
}

module.exports = { collectFiles };
