const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const mysql = require("mysql2/promise");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const { v2: cloudinary } = require("cloudinary");

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

// -------------------- BASIC CONFIGURATION --------------------

app.use(cors());
app.use(express.json({ limit: "2mb" }));

// -------------------- MYSQL CONNECTION POOL (WITH CLOUD TLS) --------------------

const db = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || "mokshith_shop",
  ssl:
    process.env.DB_HOST && process.env.DB_HOST !== "localhost"
      ? { minVersion: "TLSv1.2", rejectUnauthorized: true }
      : undefined,
  waitForConnections: true,
  connectionLimit: 50,
  maxIdle: 15,
  idleTimeout: 60000,
  queueLimit: 0,
  enableKeepAlive: true,
  keepAliveInitialDelay: 0
});

// -------------------- CLOUDINARY CONFIGURATION --------------------

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

// -------------------- IMAGE UPLOAD CONFIGURATION --------------------

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, callback) => {
    const allowedTypes = ["image/jpeg", "image/png", "image/webp", "image/gif"];
    if (!allowedTypes.includes(file.mimetype)) {
      return callback(new Error("Only JPG, PNG, WEBP and GIF images are allowed."));
    }
    callback(null, true);
  }
});

// -------------------- AUTH MIDDLEWARE --------------------

function verifyAdmin(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Admin login required." });
  }

  try {
    const decoded = jwt.verify(authHeader.split(" ")[1], process.env.JWT_SECRET);
    if (decoded.role !== "admin" || decoded.email !== process.env.ADMIN_EMAIL) {
      return res.status(403).json({ message: "Access denied." });
    }
    req.admin = decoded;
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired admin token." });
  }
}

function verifyCustomer(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Customer login required." });
  }

  try {
    const decoded = jwt.verify(authHeader.split(" ")[1], process.env.JWT_SECRET);
    if (decoded.role !== "customer" || !decoded.id) {
      return res.status(403).json({ message: "Customer access denied." });
    }
    req.customer = decoded;
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired customer token." });
  }
}

// -------------------- HEALTH --------------------

app.get("/", (req, res) => {
  res.json({ message: "Welcome to Sri Lakshmi Venkateswara Trades API" });
});

app.get("/api/health", async (req, res) => {
  try {
    await db.query("SELECT 1");
    res.json({ status: "OK", database: process.env.DB_NAME || "mokshith_shop" });
  } catch (error) {
    console.error("Health check error:", error);
    res.status(500).json({ status: "ERROR", database: "Disconnected" });
  }
});

// -------------------- ADMIN AUTH & DASHBOARD --------------------

app.post("/api/admin/login", (req, res) => {
  const { email, password } = req.body;
  if (
    !email ||
    !password ||
    email !== process.env.ADMIN_EMAIL ||
    password !== process.env.ADMIN_PASSWORD
  ) {
    return res.status(401).json({ message: "Invalid admin email or password." });
  }

  const token = jwt.sign(
    { email, role: "admin" },
    process.env.JWT_SECRET,
    { expiresIn: "12h" }
  );
  res.json({ message: "Admin login successful.", token });
});

app.post("/api/admin/pin-login", (req, res) => {
  const { pin } = req.body;
  const configuredPin = process.env.ADMIN_PIN || "1234";

  if (!pin || String(pin).trim() !== String(configuredPin).trim()) {
    return res.status(401).json({ message: "Incorrect Admin PIN." });
  }

  const token = jwt.sign(
    { email: process.env.ADMIN_EMAIL, role: "admin" },
    process.env.JWT_SECRET,
    { expiresIn: "12h" }
  );
  res.json({ message: "Admin login successful.", token });
});

app.get("/api/admin/verify", verifyAdmin, (req, res) => {
  res.json({ authenticated: true, email: req.admin.email });
});

app.get("/api/admin/dashboard", verifyAdmin, async (req, res) => {
  try {
    const [[[productCount]], [[categoryCount]], [[orderStats]]] = await Promise.all([
      db.query("SELECT COUNT(*) AS total FROM products"),
      db.query("SELECT COUNT(*) AS total FROM categories"),
      db.query(`
        SELECT
          COUNT(*) AS totalOrders,
          SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END) AS pendingOrders,
          COALESCE(SUM(CASE WHEN status = 'Delivered' THEN total ELSE 0 END), 0) AS revenue
        FROM orders
      `)
    ]);

    res.json({
      products: productCount.total,
      categories: categoryCount.total,
      orders: orderStats.totalOrders || 0,
      pendingOrders: Number(orderStats.pendingOrders || 0),
      revenue: orderStats.revenue || 0
    });
  } catch (error) {
    console.error("Dashboard error:", error);
    res.status(500).json({ message: "Unable to load dashboard." });
  }
});

// -------------------- ADMIN CATEGORIES --------------------

app.get("/api/admin/categories", verifyAdmin, async (req, res) => {
  try {
    const [categories] = await db.query(`
      SELECT
        c.id,
        c.name,
        c.parent_id AS parentId,
        c.image,
        p.name AS parentName
      FROM categories c
      LEFT JOIN categories p ON c.parent_id = p.id
      ORDER BY c.parent_id IS NOT NULL, c.id ASC
    `);
    res.json(categories);
  } catch (error) {
    console.error("Get categories error:", error);
    res.status(500).json({ message: "Unable to load categories." });
  }
});

app.post("/api/admin/categories", verifyAdmin, async (req, res) => {
  try {
    const { name, parentId, image } = req.body;
    if (!name || !name.trim()) {
      return res.status(400).json({ message: "Category name is required." });
    }

    if (parentId) {
      const [parent] = await db.execute(
        "SELECT id, parent_id FROM categories WHERE id = ?",
        [parentId]
      );
      if (!parent.length || parent[0].parent_id !== null) {
        return res.status(400).json({ message: "Choose a valid main category." });
      }
    }

    const [result] = await db.execute(
      "INSERT INTO categories (name, parent_id, image) VALUES (?, ?, ?)",
      [name.trim(), parentId || null, parentId ? null : (image || null)]
    );

    res.status(201).json({ message: "Category added successfully.", id: result.insertId });
  } catch (error) {
    console.error("Add category error:", error);
    res.status(500).json({ message: "Unable to add category." });
  }
});

app.put("/api/admin/categories", verifyAdmin, async (req, res) => {
  try {
    const { id, name, parentId, image } = req.body;
    if (!id || !name || !name.trim()) {
      return res.status(400).json({ message: "Category ID and name are required." });
    }
    if (parentId && Number(parentId) === Number(id)) {
      return res.status(400).json({ message: "A category cannot be its own parent." });
    }

    if (parentId) {
      const [parent] = await db.execute(
        "SELECT id, parent_id FROM categories WHERE id = ?",
        [parentId]
      );
      if (!parent.length || parent[0].parent_id !== null) {
        return res.status(400).json({ message: "Choose a valid main category." });
      }
    }

    await db.execute(
      "UPDATE categories SET name = ?, parent_id = ?, image = ? WHERE id = ?",
      [name.trim(), parentId || null, parentId ? null : (image || null), id]
    );

    res.json({ message: "Category updated successfully." });
  } catch (error) {
    console.error("Update category error:", error);
    res.status(500).json({ message: "Unable to update category." });
  }
});

app.delete("/api/admin/categories/:id", verifyAdmin, async (req, res) => {
  try {
    const [result] = await db.execute("DELETE FROM categories WHERE id = ?", [req.params.id]);
    if (!result.affectedRows) {
      return res.status(404).json({ message: "Category not found." });
    }
    res.json({ message: "Category deleted successfully." });
  } catch (error) {
    console.error("Delete category error:", error);
    res.status(500).json({ message: "Unable to delete category." });
  }
});

// -------------------- IMAGE UPLOAD --------------------

app.post("/api/admin/upload-image", verifyAdmin, upload.single("image"), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ message: "Please select an image." });
    }

    const uploadedImage = await new Promise((resolve, reject) => {
      const stream = cloudinary.uploader.upload_stream(
        { folder: "sri-lakshmi-trades/assets", resource_type: "image" },
        (error, result) => (error ? reject(error) : resolve(result))
      );
      stream.end(req.file.buffer);
    });

    res.json({ message: "Image uploaded successfully.", imageUrl: uploadedImage.secure_url });
  } catch (error) {
    console.error("Image upload error:", error);
    res.status(500).json({ message: "Image upload failed." });
  }
});

// -------------------- ADMIN PRODUCTS --------------------

app.get("/api/admin/products", verifyAdmin, async (req, res) => {
  try {
    const [products] = await db.query(`
      SELECT
        p.id,
        p.name,
        p.description,
        p.category_id AS categoryId,
        p.price,
        p.stock,
        p.unit,
        p.image,
        c.name AS categoryName
      FROM products p
      LEFT JOIN categories c ON p.category_id = c.id
      ORDER BY p.id DESC
    `);
    res.json(products);
  } catch (error) {
    console.error("Get products error:", error);
    res.status(500).json({ message: "Unable to load products." });
  }
});

app.post("/api/admin/products", verifyAdmin, async (req, res) => {
  try {
    const { name, description, categoryId, price, stock, unit, image } = req.body;
    if (
      !name ||
      price === undefined ||
      stock === undefined ||
      Number(price) < 0 ||
      !Number.isFinite(Number(price)) ||
      !Number.isInteger(Number(stock)) ||
      Number(stock) < 0
    ) {
      return res.status(400).json({ message: "Enter a valid product name, price and stock." });
    }

    const [result] = await db.execute(
      `INSERT INTO products (name, description, category_id, price, stock, unit, image)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        name.trim(),
        description || "",
        categoryId || null,
        Number(price),
        Number(stock),
        unit || "1 unit",
        image || null
      ]
    );

    res.status(201).json({ message: "Product added successfully.", id: result.insertId });
  } catch (error) {
    console.error("Add product error:", error);
    res.status(500).json({ message: "Unable to add product." });
  }
});

app.put("/api/admin/products", verifyAdmin, async (req, res) => {
  try {
    const { id, name, description, categoryId, price, stock, unit, image } = req.body;
    if (
      !id ||
      !name ||
      price === undefined ||
      stock === undefined ||
      Number(price) < 0 ||
      !Number.isFinite(Number(price)) ||
      !Number.isInteger(Number(stock)) ||
      Number(stock) < 0
    ) {
      return res.status(400).json({ message: "Enter valid product details." });
    }

    await db.execute(
      `UPDATE products SET
        name = ?, description = ?, category_id = ?, price = ?, stock = ?, unit = ?, image = ?
       WHERE id = ?`,
      [
        name.trim(),
        description || "",
        categoryId || null,
        Number(price),
        Number(stock),
        unit || "1 unit",
        image || null,
        id
      ]
    );

    res.json({ message: "Product updated successfully." });
  } catch (error) {
    console.error("Update product error:", error);
    res.status(500).json({ message: "Unable to update product." });
  }
});

app.delete("/api/admin/products/:id", verifyAdmin, async (req, res) => {
  try {
    const [result] = await db.execute("DELETE FROM products WHERE id = ?", [req.params.id]);
    if (!result.affectedRows) {
      return res.status(404).json({ message: "Product not found." });
    }
    res.json({ message: "Product deleted successfully." });
  } catch (error) {
    console.error("Delete product error:", error);
    res.status(500).json({ message: "Unable to delete product." });
  }
});

// -------------------- ADMIN ORDERS --------------------

app.get("/api/admin/orders", verifyAdmin, async (req, res) => {
  try {
    const [orders] = await db.query(`
      SELECT
        o.id,
        o.customer_id AS customerId,
        o.customer_name AS customerName,
        o.customer_email AS customerEmail,
        c.phone AS customerPhone,
        o.total,
        o.status,
        o.created_at AS createdAt
      FROM orders o
      LEFT JOIN customers c ON o.customer_id = c.id
      ORDER BY o.created_at DESC
    `);

    if (orders.length === 0) return res.json([]);

    const orderIds = orders.map((order) => order.id);
    const placeholders = orderIds.map(() => "?").join(",");

    const [items] = await db.execute(
      `SELECT id, order_id AS orderId, product_id AS productId, product_name AS productName, quantity, price
       FROM order_items
       WHERE order_id IN (${placeholders})
       ORDER BY id`,
      orderIds
    );

    const itemsByOrder = new Map();
    for (const item of items) {
      if (!itemsByOrder.has(item.orderId)) itemsByOrder.set(item.orderId, []);
      itemsByOrder.get(item.orderId).push(item);
    }

    res.json(
      orders.map((order) => ({
        ...order,
        items: itemsByOrder.get(order.id) || []
      }))
    );
  } catch (error) {
    console.error("Get orders error:", error);
    res.status(500).json({ message: "Unable to load orders." });
  }
});

app.put("/api/admin/orders/:id/status", verifyAdmin, async (req, res) => {
  try {
    const { status } = req.body;
    const allowedStatuses = ["Pending", "Accepted", "Rejected", "Packing", "Out for Delivery", "Delivered"];

    if (!allowedStatuses.includes(status)) {
      return res.status(400).json({ message: "Invalid order status." });
    }

    const [result] = await db.execute("UPDATE orders SET status = ? WHERE id = ?", [
      status,
      req.params.id
    ]);

    if (!result.affectedRows) {
      return res.status(404).json({ message: "Order not found." });
    }

    res.json({ message: "Order status updated successfully." });
  } catch (error) {
    console.error("Update order status error:", error);
    res.status(500).json({ message: "Unable to update order status." });
  }
});

// -------------------- CUSTOMER QUICK LOGIN (ONE-STEP PHONE LOGIN) --------------------

app.post("/api/auth/quick-login", async (req, res) => {
  try {
    const cleanName = String(req.body.name || "").trim();
    const rawPhone = String(req.body.phone || "").replace(/\D/g, "");
    const cleanPhone = rawPhone.length > 10 ? rawPhone.slice(-10) : rawPhone;

    if (!/^[0-9]{10}$/.test(cleanPhone)) {
      return res.status(400).json({ message: "Please enter a valid 10-digit mobile number." });
    }

    const [existing] = await db.execute(
      "SELECT id, name, email, phone FROM customers WHERE phone = ? LIMIT 1",
      [cleanPhone]
    );

    let customer;

    if (existing.length > 0) {
      customer = existing[0];
      if (cleanName.length >= 2 && cleanName !== customer.name) {
        await db.execute("UPDATE customers SET name = ? WHERE id = ?", [cleanName, customer.id]);
        customer.name = cleanName;
      }
    } else {
      if (cleanName.length < 2) {
        return res.status(400).json({ message: "Please enter your name." });
      }

      const placeholderEmail = `${cleanPhone}@slvt.local`;
      const [result] = await db.execute(
        "INSERT INTO customers (name, email, phone, password_hash) VALUES (?, ?, ?, ?)",
        [cleanName, placeholderEmail, cleanPhone, "QUICK_LOGIN"]
      );

      customer = {
        id: result.insertId,
        name: cleanName,
        email: placeholderEmail,
        phone: cleanPhone
      };
    }

    const token = jwt.sign(
      { id: customer.id, phone: customer.phone, role: "customer" },
      process.env.JWT_SECRET,
      { expiresIn: "60d" }
    );

    res.json({
      message: "Welcome to Sri Lakshmi Venkateswara Trades!",
      token,
      customer
    });
  } catch (error) {
    console.error("Quick login error:", error);
    res.status(500).json({ message: "Unable to sign in right now." });
  }
});

app.get("/api/auth/me", verifyCustomer, async (req, res) => {
  try {
    const [customers] = await db.execute(
      "SELECT id, name, email, phone FROM customers WHERE id = ?",
      [req.customer.id]
    );
    if (!customers.length) {
      return res.status(401).json({ message: "Customer account not found." });
    }
    res.json({ customer: customers[0] });
  } catch (error) {
    console.error("Customer verification error:", error);
    res.status(500).json({ message: "Unable to verify customer." });
  }
});

// -------------------- BUYER CHECKOUT --------------------

app.post("/api/orders", verifyCustomer, async (req, res) => {
  let connection;

  try {
    const { items } = req.body;
    if (!Array.isArray(items) || items.length === 0 || items.length > 50) {
      return res.status(400).json({ message: "Your cart is empty or contains too many items." });
    }

    const quantities = new Map();
    for (const item of items) {
      const id = Number(item.productId);
      const quantity = Number(item.quantity);
      if (!Number.isInteger(id) || id < 1 || !Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
        return res.status(400).json({ message: "Invalid product or quantity." });
      }
      quantities.set(id, (quantities.get(id) || 0) + quantity);
    }

    for (const quantity of quantities.values()) {
      if (quantity > 100) {
        return res.status(400).json({ message: "Maximum quantity per product is 100." });
      }
    }

    connection = await db.getConnection();
    await connection.beginTransaction();

    const [customers] = await connection.execute(
      "SELECT id, name, email, phone FROM customers WHERE id = ?",
      [req.customer.id]
    );

    if (!customers.length) {
      throw new Error("Customer account not found.");
    }

    const customer = customers[0];
    const orderItems = [];
    let total = 0;

    const sortedEntries = [...quantities.entries()].sort((a, b) => a[0] - b[0]);

    for (const [productId, quantity] of sortedEntries) {
      const [products] = await connection.execute(
        "SELECT id, name, price, stock FROM products WHERE id = ? FOR UPDATE",
        [productId]
      );

      if (!products.length) {
        throw new Error(`Product ${productId} does not exist.`);
      }

      const product = products[0];
      if (product.stock < quantity) {
        throw new Error(`Insufficient stock for ${product.name}. Available: ${product.stock}.`);
      }

      const price = Number(product.price);
      total += price * quantity;

      orderItems.push({
        productId: product.id,
        productName: product.name,
        quantity,
        price
      });

      const [updateResult] = await connection.execute(
        "UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?",
        [quantity, productId, quantity]
      );

      if (updateResult.affectedRows !== 1) {
        throw new Error(`Stock changed while ordering ${product.name}. Please retry.`);
      }
    }

    const [orderResult] = await connection.execute(
      `INSERT INTO orders (customer_id, customer_name, customer_email, delivery_address, total, status)
       VALUES (?, ?, ?, NULL, ?, 'Pending')`,
      [customer.id, customer.name, customer.email, total]
    );

    const orderId = orderResult.insertId;

    const itemPlaceholders = orderItems.map(() => "(?, ?, ?, ?, ?)").join(",");
    const itemValues = orderItems.flatMap((item) => [
      orderId,
      item.productId,
      item.productName,
      item.quantity,
      item.price
    ]);

    await connection.execute(
      `INSERT INTO order_items (order_id, product_id, product_name, quantity, price)
       VALUES ${itemPlaceholders}`,
      itemValues
    );

    await connection.commit();

    res.status(201).json({
      message: "Order placed successfully.",
      orderId,
      total,
      status: "Pending"
    });
  } catch (error) {
    if (connection) await connection.rollback();
    console.error("Checkout error:", error);
    const statusCode = error.message === "Customer account not found." ? 401 : 400;
    res.status(statusCode).json({ message: error.message || "Unable to place order." });
  } finally {
    if (connection) connection.release();
  }
});

// -------------------- CUSTOMER ORDER HISTORY --------------------

app.get("/api/orders/my-orders", verifyCustomer, async (req, res) => {
  try {
    const [orders] = await db.execute(
      "SELECT id, total, status, created_at AS createdAt FROM orders WHERE customer_id = ? ORDER BY id DESC",
      [req.customer.id]
    );

    if (orders.length === 0) return res.json([]);

    const orderIds = orders.map((order) => order.id);
    const placeholders = orderIds.map(() => "?").join(",");

    const [items] = await db.execute(
      `SELECT order_id AS orderId, product_id AS productId, product_name AS productName, quantity, price
       FROM order_items
       WHERE order_id IN (${placeholders})`,
      orderIds
    );

    const itemsByOrder = new Map();
    for (const item of items) {
      if (!itemsByOrder.has(item.orderId)) itemsByOrder.set(item.orderId, []);
      itemsByOrder.get(item.orderId).push(item);
    }

    res.json(
      orders.map((order) => ({
        ...order,
        items: itemsByOrder.get(order.id) || []
      }))
    );
  } catch (error) {
    console.error("Customer order history error:", error);
    res.status(500).json({ message: "Unable to load your orders." });
  }
});

// -------------------- PUBLIC BUYER APIs (OPTIMIZED) --------------------

app.get("/api/categories", async (req, res) => {
  try {
    res.set("Cache-Control", "public, max-age=30");
    const [categories] = await db.query(`
      SELECT
        c.id,
        c.name,
        c.parent_id AS parentId,
        c.image,
        p.name AS parentName
      FROM categories c
      LEFT JOIN categories p ON c.parent_id = p.id
      ORDER BY c.id ASC
    `);
    res.json(categories);
  } catch (error) {
    console.error("Buyer categories error:", error);
    res.status(500).json({ message: "Unable to load categories." });
  }
});

app.get("/api/products", async (req, res) => {
  try {
    res.set("Cache-Control", "public, max-age=15");

    const search = String(req.query.search || "").trim();
    const categoryId = req.query.categoryId ? Number(req.query.categoryId) : null;
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(200, Math.max(1, Number.parseInt(req.query.limit, 10) || 100));
    const offset = (page - 1) * limit;

    if (categoryId !== null && (!Number.isInteger(categoryId) || categoryId < 1)) {
      return res.status(400).json({ message: "Invalid category." });
    }

    const conditions = ["p.stock > 0"];
    const params = [];

    if (search) {
      conditions.push("(p.name LIKE ? OR p.description LIKE ?)");
      params.push(`%${search}%`, `%${search}%`);
    }

    if (categoryId !== null) {
      const [subcats] = await db.execute(
        "SELECT id FROM categories WHERE parent_id = ?",
        [categoryId]
      );
      const catIds = [categoryId, ...subcats.map((s) => s.id)];
      conditions.push(`p.category_id IN (${catIds.map(() => "?").join(",")})`);
      params.push(...catIds);
    }

    const where = conditions.join(" AND ");

    const [[products], [[count]]] = await Promise.all([
      db.execute(
        `SELECT
          p.id,
          p.name,
          p.description,
          p.category_id AS categoryId,
          p.price,
          p.stock,
          p.unit,
          p.image,
          c.name AS categoryName
        FROM products p
        LEFT JOIN categories c ON p.category_id = c.id
        WHERE ${where}
        ORDER BY p.id DESC
        LIMIT ${limit} OFFSET ${offset}`,
        params
      ),
      db.execute(
        `SELECT COUNT(*) AS total FROM products p WHERE ${where}`,
        params
      )
    ]);

    res.json({
      products,
      page,
      limit,
      total: count.total,
      totalPages: Math.ceil(count.total / limit)
    });
  } catch (error) {
    console.error("Buyer products error:", error);
    res.status(500).json({ message: "Unable to load products." });
  }
});

// -------------------- UNKNOWN ROUTES & ERROR HANDLER --------------------

app.use("/api", (req, res) => {
  res.status(404).json({ message: "API route not found.", path: req.originalUrl });
});

app.use((error, req, res, next) => {
  console.error("Server error:", error);
  if (error instanceof multer.MulterError) {
    return res.status(400).json({ message: error.message });
  }
  res.status(500).json({ message: error.message || "Internal server error." });
});

async function startServer() {
  try {
    await db.query("SELECT 1");
    console.log(`MySQL connected successfully to database: ${process.env.DB_NAME || "mokshith_shop"}`);

    if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD || !process.env.JWT_SECRET) {
      throw new Error("Admin credentials or JWT_SECRET missing in .env");
    }

    app.listen(PORT, () => {
      console.log(`Sri Lakshmi Venkateswara Trades backend running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Server startup failed:", error.message);
    process.exit(1);
  }
}

startServer();
