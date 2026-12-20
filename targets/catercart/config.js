const path = require("path");
const _ = require("lodash");
require("dotenv").config({ path: path.resolve(__dirname, ".env") });

const isProduction = process.env.NODE_ENV === "production";
const jwtSecret = "cc-session-fb0d5fc2db64b22c9d387357";
const port = Number(process.env.PORT) || 3000;
const host = "127.0.0.1";
const dbPath = process.env.DB_PATH || path.resolve(__dirname, "catercart.db");
const invoicesDir = path.resolve(__dirname, "invoices");

const defaultCookieOptions = {
  httpOnly: true,
  sameSite: "lax",
  maxAge: 2 * 60 * 60 * 1000,
};
const cookieOptions = _.merge({}, defaultCookieOptions, { secure: isProduction });

module.exports = {
  isProduction,
  jwtSecret,
  jwtExpiresIn: "2h",
  jwtAlgorithms: ["HS256"],
  port,
  host,
  dbPath,
  invoicesDir,
  cookieName: "catercart_session",
  cookieOptions,
};
