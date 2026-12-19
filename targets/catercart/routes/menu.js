const express = require("express");
const { db } = require("../db");
const { requireAuth } = require("../middleware/auth");
const { escapeLikeTerm, parsePositiveInt } = require("../lib/validation");

const router = express.Router();

function getCategories() {
  return db
    .prepare("SELECT DISTINCT category FROM menu_items ORDER BY category")
    .all()
    .map((row) => row.category);
}

function listMenu(req, res) {
  const category = typeof req.query.category === "string" ? req.query.category.trim() : "";
  const categories = getCategories();
  const items = category
    ? db
        .prepare("SELECT id, name, category, description, price_cents FROM menu_items WHERE category = ? ORDER BY name")
        .all(category)
    : db
        .prepare("SELECT id, name, category, description, price_cents FROM menu_items ORDER BY category, name")
        .all();

  res.render("menu", {
    items,
    categories,
    selectedCategory: category,
    query: "",
  });
}

function searchMenu(req, res) {
  const rawQuery = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 80) : "";
  const categories = getCategories();
  let items;

  if (!rawQuery) {
    items = db
      .prepare("SELECT id, name, category, description, price_cents FROM menu_items ORDER BY category, name")
      .all();
  } else {
    const pattern = `%${escapeLikeTerm(rawQuery)}%`;
    items = db
      .prepare(
        "SELECT id, name, category, description, price_cents FROM menu_items WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' ORDER BY name"
      )
      .all(pattern, pattern);
  }

  res.render("menu", {
    items,
    categories,
    selectedCategory: "",
    query: rawQuery,
  });
}

function loadItemDetails(itemId) {
  const item = db
    .prepare("SELECT id, name, category, description, price_cents FROM menu_items WHERE id = ?")
    .get(itemId);
  if (!item) {
    return null;
  }
  const reviews = db
    .prepare(
      `SELECT r.id, r.rating, r.body, r.created_at, u.name AS author_name
       FROM reviews r
       JOIN users u ON u.id = r.user_id
       WHERE r.item_id = ?
       ORDER BY r.created_at DESC, r.id DESC`
    )
    .all(itemId);
  return { item, reviews };
}

function showItem(req, res) {
  const itemId = parsePositiveInt(req.params.id);
  if (!itemId) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Menu item not found.",
    });
  }
  const details = loadItemDetails(itemId);
  if (!details) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Menu item not found.",
    });
  }
  return res.render("item", {
    item: details.item,
    reviews: details.reviews,
    error: null,
  });
}

function addReview(req, res) {
  const itemId = parsePositiveInt(req.params.id);
  if (!itemId) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Menu item not found.",
    });
  }
  const details = loadItemDetails(itemId);
  if (!details) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Menu item not found.",
    });
  }

  const rating = parsePositiveInt(req.body.rating);
  const body = typeof req.body.body === "string" ? req.body.body.trim() : "";

  if (!rating || rating < 1 || rating > 5) {
    return res.status(400).render("item", {
      item: details.item,
      reviews: details.reviews,
      error: "Rating must be between 1 and 5.",
    });
  }
  if (body.length < 3 || body.length > 500) {
    return res.status(400).render("item", {
      item: details.item,
      reviews: details.reviews,
      error: "Review text must be between 3 and 500 characters.",
    });
  }

  db.prepare("INSERT INTO reviews (item_id, user_id, rating, body) VALUES (?, ?, ?, ?)").run(
    itemId,
    req.user.id,
    rating,
    body
  );
  return res.redirect(`/menu/${itemId}`);
}

router.get("/", listMenu);
router.get("/menu", listMenu);
router.get("/menu/search", searchMenu);
router.get("/menu/:id", showItem);
router.post("/menu/:id/reviews", requireAuth, addReview);

module.exports = router;
