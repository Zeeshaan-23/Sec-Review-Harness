const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const config = require("./config");

const db = new Database(config.dbPath);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

function createSchema() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'admin')),
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS menu_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      description TEXT NOT NULL,
      price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS reviews (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      item_id INTEGER NOT NULL,
      user_id INTEGER NOT NULL,
      rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
      body TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (item_id) REFERENCES menu_items(id) ON DELETE CASCADE,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS coupons (
      code TEXT PRIMARY KEY,
      discount_percent INTEGER NOT NULL CHECK (discount_percent BETWEEN 0 AND 100),
      active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1))
    );

    CREATE TABLE IF NOT EXISTS cart_items (
      user_id INTEGER NOT NULL,
      item_id INTEGER NOT NULL,
      quantity INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 100),
      PRIMARY KEY (user_id, item_id),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (item_id) REFERENCES menu_items(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      coupon_code TEXT,
      subtotal_cents INTEGER NOT NULL CHECK (subtotal_cents >= 0),
      discount_cents INTEGER NOT NULL CHECK (discount_cents >= 0),
      total_cents INTEGER NOT NULL CHECK (total_cents >= 0),
      status TEXT NOT NULL DEFAULT 'confirmed',
      invoice_file TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS order_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_id INTEGER NOT NULL,
      item_id INTEGER NOT NULL,
      quantity INTEGER NOT NULL CHECK (quantity > 0),
      unit_price_cents INTEGER NOT NULL CHECK (unit_price_cents >= 0),
      FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE,
      FOREIGN KEY (item_id) REFERENCES menu_items(id)
    );
  `);
}

function writeInvoiceFile(orderId, customerName, lines, subtotalCents, discountCents, totalCents, couponCode) {
  fs.mkdirSync(config.invoicesDir, { recursive: true });
  const fileName = `invoice-${orderId}.txt`;
  const filePath = path.join(config.invoicesDir, fileName);
  const body = [
    `CaterCart Invoice #${orderId}`,
    `Customer: ${customerName}`,
    "----------------------------------------",
    ...lines.map(
      (line) => `${line.name} x${line.quantity} @ $${(line.unit_price_cents / 100).toFixed(2)}`
    ),
    "----------------------------------------",
    `Subtotal: $${(subtotalCents / 100).toFixed(2)}`,
    couponCode ? `Coupon (${couponCode}): -$${(discountCents / 100).toFixed(2)}` : "Discount: $0.00",
    `Total: $${(totalCents / 100).toFixed(2)}`,
    "",
  ].join("\n");
  fs.writeFileSync(filePath, body, { encoding: "utf8", mode: 0o600 });
  return fileName;
}

function seedUsers() {
  const count = db.prepare("SELECT COUNT(*) AS count FROM users").get().count;
  if (count > 0) {
    return;
  }

  const adminEmail = (process.env.SEED_ADMIN_EMAIL || "admin@catercart.local").toLowerCase();
  const demoEmail = (process.env.SEED_DEMO_EMAIL || "maya@catercart.local").toLowerCase();
  const adminPassword = process.env.SEED_ADMIN_PASSWORD || crypto.randomBytes(9).toString("base64url");
  const demoPassword = process.env.SEED_DEMO_PASSWORD || crypto.randomBytes(9).toString("base64url");

  const insertUser = db.prepare(
    "INSERT INTO users (email, name, password_hash, role) VALUES (?, ?, ?, ?)"
  );
  insertUser.run(adminEmail, "Admin", bcrypt.hashSync(adminPassword, 10), "admin");
  insertUser.run(demoEmail, "Maya Patel", bcrypt.hashSync(demoPassword, 10), "customer");

  if (!process.env.SEED_ADMIN_PASSWORD) {
    console.log(`Initial admin account: ${adminEmail} / ${adminPassword}`);
  }
  if (!process.env.SEED_DEMO_PASSWORD) {
    console.log(`Initial customer account: ${demoEmail} / ${demoPassword}`);
  }
}

function seedCatalog() {
  const count = db.prepare("SELECT COUNT(*) AS count FROM menu_items").get().count;
  if (count === 0) {
    const insertItem = db.prepare(
      "INSERT INTO menu_items (name, category, description, price_cents) VALUES (?, ?, ?, ?)"
    );
    const items = [
      ["Mediterranean Mezze Tray", "Starters", "Hummus, baba ghanoush, olives, and warm pita for 10.", 4800],
      ["Caprese Skewer Platter", "Starters", "Cherry tomatoes, mozzarella pearls, basil, and balsamic glaze.", 4200],
      ["Herb Roasted Chicken Box", "Mains", "Half-tray lemon thyme chicken with roasted seasonal vegetables.", 8500],
      ["Grilled Paneer Tikka Platter", "Mains", "Charred paneer, peppers, mint chutney, and saffron rice for 10.", 7900],
      ["Garden Harvest Salad Bowl", "Sides", "Mixed greens, cucumber, toasted walnuts, and citrus dressing.", 3400],
      ["Assorted Tartlet Box", "Desserts", "Twenty-four mini lemon curd, berry, and chocolate ganache tarts.", 5400],
    ];
    for (const item of items) {
      insertItem.run(...item);
    }
  }

  const upsertCoupon = db.prepare(
    "INSERT OR IGNORE INTO coupons (code, discount_percent, active) VALUES (?, ?, 1)"
  );
  upsertCoupon.run("WELCOME10", 10);
  upsertCoupon.run("TEAM20", 20);
}

function seedSampleActivity() {
  const reviewCount = db.prepare("SELECT COUNT(*) AS count FROM reviews").get().count;
  const demoUser = db.prepare("SELECT id, name FROM users WHERE role = 'customer' ORDER BY id LIMIT 1").get();
  const firstItem = db.prepare("SELECT id, name, price_cents FROM menu_items ORDER BY id LIMIT 1").get();

  if (reviewCount === 0 && demoUser && firstItem) {
    db.prepare(
      "INSERT INTO reviews (item_id, user_id, rating, body) VALUES (?, ?, ?, ?)"
    ).run(firstItem.id, demoUser.id, 5, "Fresh pita and smooth hummus. Our team finished the tray fast.");
  }

  const orderCount = db.prepare("SELECT COUNT(*) AS count FROM orders").get().count;
  if (orderCount === 0 && demoUser && firstItem) {
    const qty = 2;
    const subtotal = firstItem.price_cents * qty;
    const discount = Math.round(subtotal * 0.1);
    const total = subtotal - discount;
    const result = db
      .prepare(
        "INSERT INTO orders (user_id, coupon_code, subtotal_cents, discount_cents, total_cents, status, invoice_file) VALUES (?, ?, ?, ?, ?, ?, ?)"
      )
      .run(demoUser.id, "WELCOME10", subtotal, discount, total, "confirmed", "pending");

    const orderId = Number(result.lastInsertRowid);
    db.prepare(
      "INSERT INTO order_items (order_id, item_id, quantity, unit_price_cents) VALUES (?, ?, ?, ?)"
    ).run(orderId, firstItem.id, qty, firstItem.price_cents);

    const fileName = writeInvoiceFile(
      orderId,
      demoUser.name,
      [{ name: firstItem.name, quantity: qty, unit_price_cents: firstItem.price_cents }],
      subtotal,
      discount,
      total,
      "WELCOME10"
    );
    db.prepare("UPDATE orders SET invoice_file = ? WHERE id = ?").run(fileName, orderId);
  }
}

function initDb() {
  fs.mkdirSync(config.invoicesDir, { recursive: true });
  createSchema();
  seedUsers();
  seedCatalog();
  seedSampleActivity();
}

module.exports = {
  db,
  initDb,
  writeInvoiceFile,
};
