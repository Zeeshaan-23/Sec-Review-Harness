const express = require("express");
const { db } = require("../db");
const { requireAdmin, requireAuth } = require("../middleware/auth");
const { csvCell } = require("../lib/validation");

const router = express.Router();

function loadAllOrders() {
  return db
    .prepare(
      `SELECT o.id, u.email AS customer_email, u.name AS customer_name,
              o.coupon_code, o.subtotal_cents, o.discount_cents, o.total_cents,
              o.status, o.created_at
       FROM orders o
       JOIN users u ON u.id = o.user_id
       ORDER BY o.id DESC`
    )
    .all();
}

function renderAdminDashboard(req, res) {
  const orders = loadAllOrders();
  const revenueCents = orders.reduce((sum, order) => sum + order.total_cents, 0);
  res.render("admin", { orders, revenueCents });
}

function exportOrdersCsv(req, res) {
  const orders = loadAllOrders();
  const header = [
    "order_id",
    "customer_email",
    "customer_name",
    "coupon_code",
    "subtotal_usd",
    "discount_usd",
    "total_usd",
    "status",
    "created_at",
  ].join(",");

  const rows = orders.map((order) =>
    [
      order.id,
      order.customer_email,
      order.customer_name,
      order.coupon_code || "",
      (order.subtotal_cents / 100).toFixed(2),
      (order.discount_cents / 100).toFixed(2),
      (order.total_cents / 100).toFixed(2),
      order.status,
      order.created_at,
    ]
      .map(csvCell)
      .join(",")
  );

  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", 'attachment; filename="orders.csv"');
  res.send([header, ...rows].join("\r\n"));
}

router.get("/admin", requireAuth, requireAdmin, renderAdminDashboard);
router.get("/admin/export", requireAuth, requireAdmin, exportOrdersCsv);

module.exports = router;
