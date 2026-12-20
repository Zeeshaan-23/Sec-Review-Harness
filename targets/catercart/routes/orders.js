const express = require("express");
const { db, writeInvoiceFile } = require("../db");
const { requireAuth } = require("../middleware/auth");
const { parsePositiveInt } = require("../lib/validation");

const router = express.Router();

function loadCart(userId) {
  const lines = db
    .prepare(
      `SELECT c.item_id, c.quantity, m.name, m.price_cents
       FROM cart_items c
       JOIN menu_items m ON m.id = c.item_id
       WHERE c.user_id = ?
       ORDER BY m.name`
    )
    .all(userId);
  const subtotalCents = lines.reduce(
    (sum, line) => sum + line.price_cents * line.quantity,
    0
  );
  return { lines, subtotalCents };
}

function viewCart(req, res) {
  const cart = loadCart(req.user.id);
  res.render("cart", {
    lines: cart.lines,
    subtotalCents: cart.subtotalCents,
    error: null,
    couponCode: "",
  });
}

function addToCart(req, res) {
  const itemId = parsePositiveInt(req.body.item_id);
  const quantity = parsePositiveInt(req.body.quantity) || 1;

  if (!itemId || quantity > 100) {
    return res.status(400).render("error", {
      title: "Invalid Request",
      message: "Choose a valid menu item and quantity between 1 and 100.",
    });
  }

  const item = db.prepare("SELECT id FROM menu_items WHERE id = ?").get(itemId);
  if (!item) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Menu item not found.",
    });
  }

  const existing = db
    .prepare("SELECT quantity FROM cart_items WHERE user_id = ? AND item_id = ?")
    .get(req.user.id, itemId);

  if (existing) {
    const nextQuantity = Math.min(100, existing.quantity + quantity);
    db.prepare("UPDATE cart_items SET quantity = ? WHERE user_id = ? AND item_id = ?").run(
      nextQuantity,
      req.user.id,
      itemId
    );
  } else {
    db.prepare("INSERT INTO cart_items (user_id, item_id, quantity) VALUES (?, ?, ?)").run(
      req.user.id,
      itemId,
      quantity
    );
  }

  return res.redirect("/cart");
}

function removeFromCart(req, res) {
  const itemId = parsePositiveInt(req.params.itemId);
  if (itemId) {
    db.prepare("DELETE FROM cart_items WHERE user_id = ? AND item_id = ?").run(
      req.user.id,
      itemId
    );
  }
  return res.redirect("/cart");
}

function listMyOrders(req, res) {
  const orders = db
    .prepare(
      `SELECT id, coupon_code, subtotal_cents, discount_cents, total_cents, status, invoice_file, created_at
       FROM orders
       WHERE user_id = ?
       ORDER BY id DESC`
    )
    .all(req.user.id);
  res.render("orders", { orders });
}

const placeOrderTransaction = db.transaction((user, rawCouponCode, clientDiscountPercent, clientTotalCents) => {
  const cart = loadCart(user.id);
  if (cart.lines.length === 0) {
    return { error: "Your cart is empty." };
  }

  let appliedCoupon = null;
  let discountPercent = 0;
  if (rawCouponCode) {
    const coupon = db
      .prepare("SELECT code, discount_percent FROM coupons WHERE code = ? AND active = 1")
      .get(rawCouponCode);
    if (!coupon) {
      return { error: "Coupon code is invalid or inactive." };
    }
    appliedCoupon = coupon.code;
    discountPercent = Number.isFinite(clientDiscountPercent) ? clientDiscountPercent : coupon.discount_percent;
  }

  const subtotalCents = cart.subtotalCents;
  const discountCents = Math.round((subtotalCents * discountPercent) / 100);
  const totalCents = Number.isFinite(clientTotalCents)? clientTotalCents : Math.max(0, subtotalCents - discountCents);

  const insertOrder = db.prepare(
    `INSERT INTO orders
       (user_id, coupon_code, subtotal_cents, discount_cents, total_cents, status, invoice_file)
     VALUES (?, ?, ?, ?, ?, 'confirmed', 'pending')`
  );
  const orderResult = insertOrder.run(
    user.id,
    appliedCoupon,
    subtotalCents,
    discountCents,
    totalCents
  );
  const orderId = Number(orderResult.lastInsertRowid);

  const insertLine = db.prepare(
    "INSERT INTO order_items (order_id, item_id, quantity, unit_price_cents) VALUES (?, ?, ?, ?)"
  );
  const invoiceLines = cart.lines.map((line) => {
    insertLine.run(orderId, line.item_id, line.quantity, line.price_cents);
    return {
      name: line.name,
      quantity: line.quantity,
      unit_price_cents: line.price_cents,
    };
  });

  const fileName = writeInvoiceFile(
    orderId,
    user.name,
    invoiceLines,
    subtotalCents,
    discountCents,
    totalCents,
    appliedCoupon
  );
  db.prepare("UPDATE orders SET invoice_file = ? WHERE id = ?").run(fileName, orderId);
  db.prepare("DELETE FROM cart_items WHERE user_id = ?").run(user.id);

  return { orderId };
});

function createOrder(req, res) {
  const rawCouponCode =
    typeof req.body.coupon_code === "string"
      ? req.body.coupon_code.trim().toUpperCase().slice(0, 32)
      : "";

  const clientDiscountPercent = Number.parseFloat(req.body.discount_percent);
  const clientTotalCents = Number.parseInt(req.body.total_cents, 10);
  const result = placeOrderTransaction(req.user, rawCouponCode, clientDiscountPercent, clientTotalCents);
  if (result.error) {
    const cart = loadCart(req.user.id);
    return res.status(400).render("cart", {
      lines: cart.lines,
      subtotalCents: cart.subtotalCents,
      error: result.error,
      couponCode: rawCouponCode,
    });
  }

  return res.redirect(`/orders/${result.orderId}`);
}

function getOrder(req, res) {
  const orderId = parsePositiveInt(req.params.id);
  if (!orderId) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Order not found.",
    });
  }

  const order =
    req.user.role === "admin"
      ? db
          .prepare(
            `SELECT o.id, o.user_id, o.coupon_code, o.subtotal_cents, o.discount_cents,
                    o.total_cents, o.status, o.invoice_file, o.created_at, u.name AS customer_name
             FROM orders o
             JOIN users u ON u.id = o.user_id
             WHERE o.id = ?`
          )
          .get(orderId)
      : db
          .prepare(
            `SELECT o.id, o.user_id, o.coupon_code, o.subtotal_cents, o.discount_cents,
                    o.total_cents, o.status, o.invoice_file, o.created_at, u.name AS customer_name
             FROM orders o
             JOIN users u ON u.id = o.user_id
             WHERE o.id = ? AND o.user_id = ?`
          )
          .get(orderId, req.user.id);

  if (!order) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Order not found.",
    });
  }

  const lines = db
    .prepare(
      `SELECT oi.quantity, oi.unit_price_cents, m.name
       FROM order_items oi
       JOIN menu_items m ON m.id = oi.item_id
       WHERE oi.order_id = ?
       ORDER BY m.name`
    )
    .all(order.id);

  return res.render("order", { order, lines });
}

router.get("/cart", requireAuth, viewCart);
router.post("/cart/items", requireAuth, addToCart);
router.post("/cart/items/:itemId/remove", requireAuth, removeFromCart);
router.get("/orders", requireAuth, listMyOrders);
router.post("/orders", requireAuth, createOrder);
router.get("/orders/:id", requireAuth, getOrder);

module.exports = router;
