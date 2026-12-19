const fs = require("fs");
const path = require("path");
const config = require("../config");

const INVOICE_NAME_PATTERN = /^[a-zA-Z0-9._-]+\.(txt|pdf)$/;

function parsePositiveInt(raw) {
  if (typeof raw === "number" && Number.isInteger(raw) && raw > 0) {
    return raw;
  }
  if (typeof raw !== "string" || !/^\d+$/.test(raw)) {
    return null;
  }
  const value = Number(raw);
  return Number.isSafeInteger(value) && value > 0 ? value : null;
}

function isSafeNextPath(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 200) {
    return false;
  }
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) {
    return false;
  }
  if (/[\r\n\0]/.test(raw)) {
    return false;
  }
  try {
    const parsed = new URL(raw, "http://127.0.0.1");
    return parsed.origin === "http://127.0.0.1" && parsed.pathname.startsWith("/");
  } catch {
    return false;
  }
}

function safeNextOrDefault(raw, fallback = "/menu") {
  return isSafeNextPath(raw) ? raw : fallback;
}

function formatMoney(cents) {
  return `$${(Number(cents || 0) / 100).toFixed(2)}`;
}

function csvCell(value) {
  let text = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    text = `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function resolveInvoicePath(rawName) {
  if (typeof rawName !== "string" || !INVOICE_NAME_PATTERN.test(rawName)) {
    return null;
  }
  const baseName = path.basename(rawName);
  if (baseName !== rawName) {
    return null;
  }
  const rootDir = fs.realpathSync(config.invoicesDir);
  const candidate = path.resolve(rootDir, baseName);
  if (!candidate.startsWith(rootDir + path.sep) || !fs.existsSync(candidate)) {
    return null;
  }
  const realCandidate = fs.realpathSync(candidate);
  if (!realCandidate.startsWith(rootDir + path.sep)) {
    return null;
  }
  const stats = fs.statSync(realCandidate);
  if (!stats.isFile()) {
    return null;
  }
  return { filePath: realCandidate, fileName: baseName };
}

function isValidEmail(raw) {
  if (typeof raw !== "string") {
    return false;
  }
  const trimmed = raw.trim();
  return trimmed.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed);
}

function escapeLikeTerm(raw) {
  return raw.replace(/[\\%_]/g, "\\$&");
}

module.exports = {
  parsePositiveInt,
  isSafeNextPath,
  safeNextOrDefault,
  formatMoney,
  csvCell,
  resolveInvoicePath,
  isValidEmail,
  escapeLikeTerm,
};
