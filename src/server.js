const express = require("express");
const dotenv = require("dotenv");
const pool = require("./config/mysql");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

dotenv.config();
const app = express();

app.use(cors({
  origin: "http://localhost:3000", 
  credentials: true,
  methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));

// Middleware
app.use(cors());
app.use(express.json());

// Test route
app.get("/", (req, res) => {
  res.send("Smartify API running (MySQL)");
});

/* ================= PRODUCTS ================= */

// Get all products
app.get("/api/products", async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM products");
    res.json(rows);
  } catch (error) {
    console.error("Products error:", error);
    res.status(500).json({ message: "Server error" });
  }
});

// Get product by ID
app.get("/api/products/:id", async (req, res) => {
  try {
    const { id } = req.params;

    const [rows] = await pool.query(
      "SELECT * FROM products WHERE id = ?",
      [id]
    );

    if (rows.length === 0) {
      return res.status(404).json({ message: "Product not found" });
    }

    res.json(rows[0]);
  } catch (error) {
    console.error("Product by ID error:", error);
    res.status(500).json({ message: "Server error" });
  }
});

/* ================= AUTH ================= */

/* ================= ADMIN PRODUCT MANAGEMENT ================= */

// Add a new product (Admin)
app.post("/api/admin/products", async (req, res) => {
  const { name, price, image, quantity, sale } = req.body;

  if (!name || !price || !quantity) {
    return res.status(400).json({ message: "Name, price, and quantity are required" });
  }

  try {
    // Default sale to false if not provided
    const saleValue = sale || false;
    
    const [result] = await pool.query(
      "INSERT INTO products (name, price, image, quantity, sale) VALUES (?, ?, ?, ?, ?)",
      [name, price, image, quantity, saleValue]
    );

    res.status(201).json({
      id: result.insertId,
      name,
      price,
      image,
      quantity,
      sale: saleValue
    });
  } catch (error) {
    console.error("Error adding product:", error);
    res.status(500).json({ message: "Server error" });
  }
});

// Update a product (Admin)
app.put("/api/admin/products/:id", async (req, res) => {
  const { id } = req.params;
  const { name, price, image, quantity, sale } = req.body;

  try {
    const [result] = await pool.query(
      `UPDATE products 
       SET name = ?, price = ?, image = ?, quantity = ?, sale = ?
       WHERE id = ?`,
      [name, price, image, quantity, sale, id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ message: "Product not found" });
    }

    res.json({ message: "Product updated successfully" });
  } catch (error) {
    console.error("Error updating product:", error);
    res.status(500).json({ message: "Server error" });
  }
});

// Delete a product (Admin)
app.delete("/api/admin/products/:id", async (req, res) => {
  const { id } = req.params;

  try {
    const [result] = await pool.query("DELETE FROM products WHERE id = ?", [id]);

    if (result.affectedRows === 0) {
      return res.status(404).json({ message: "Product not found" });
    }

    res.json({ message: "Product deleted successfully" });
  } catch (error) {
    console.error("Error deleting product:", error);
    res.status(500).json({ message: "Server error" });
  }
});


app.post("/api/admin/login", async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: "Email and password required" });
  }

  try {
    const [rows] = await pool.query(
      "SELECT * FROM admin_users WHERE email = ?",
      [email]
    );

    if (rows.length === 0) {
      // Don't give too much info for security
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const admin = rows[0];
    const match = password === admin.password;

    if (!match) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    // Update last login
    await pool.query(
      "UPDATE admin_users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
      [admin.id]
    );

    // Create admin JWT token
    const token = jwt.sign(
      { 
        id: admin.id, 
        email: admin.email, 
        username: admin.username,
        type: 'admin'
      },
      process.env.JWT_SECRET,
      { expiresIn: "8h" }
    );

    res.json({
      message: "Login successful",
      token,
      admin: {
        id: admin.id,
        username: admin.username,
        email: admin.email
      }
    });
  } catch (error) {
    console.error("Admin login error:", error);
    res.status(500).json({ message: "Server error" });
  }
});

/* ================= SIMPLIFIED ADMIN MIDDLEWARE ================= */

const authenticateAdmin = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ message: "Authentication required" });
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    
    app.post("/api/admin/login", async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: "Email and password required" });
  }

  try {
    const [rows] = await pool.query(
      "SELECT * FROM admin_users WHERE email = ?",
      [email]
    );

    if (rows.length === 0) {
      
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const admin = rows[0];
    const match = await bcrypt.compare(password, admin.password);

    if (!match) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    // Update last login
    await pool.query(
      "UPDATE admin_users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
      [admin.id]
    );

    // Create admin JWT token
    const token = jwt.sign(
      { 
        id: admin.id, 
        email: admin.email, 
        username: admin.username,
        type: 'admin'
      },
      process.env.JWT_SECRET,
      { expiresIn: "8h" }
    );

    res.json({
      message: "Login successful",
      token,
      admin: {
        id: admin.id,
        username: admin.username,
        email: admin.email
      }
    });
  } catch (error) {
    console.error("Admin login error:", error);
    res.status(500).json({ message: "Server error" });
  }
});

/* ================= SIMPLIFIED ADMIN MIDDLEWARE ================= */

const authenticateAdmin = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ message: "Authentication required" });
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    
    // Simple check - if token exists and is valid, allow access
    // Since there's only one admin, we don't need complex checks
    req.admin = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
};
    req.admin = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
};


/* ===================== ORDER ROUTES ===================== */
app.get("/api/orders/test", async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM orders ORDER BY created_at DESC");
    res.json({
      count: rows.length,
      orders: rows
    });
  } catch (error) {
    console.error("Test orders error:", error);
    res.status(500).json({ message: "Server error" });
  }
});
// Create new order
app.post("/api/orders", async (req, res) => {
  try {
    const {
      order_number,
      customer_email,
      customer_first_name,
      customer_last_name,
      customer_phone,
      shipping_address,
      shipping_city,
      shipping_country,
      shipping_postal_code,
      shipping_method,
      shipping_cost,
      payment_method,
      billing_same_as_shipping,
      billing_address,
      subtotal,
      total_amount,
      items,
      newsletter_subscription,
      notes
    } = req.body;

    // Validate required fields
    if (!customer_email || !customer_first_name || !customer_phone || !shipping_address) {
      return res.status(400).json({ message: "Missing required fields" });
    }

    // Insert order into database
    const [result] = await pool.query(
      `INSERT INTO orders (
        order_number, customer_email, customer_first_name, customer_last_name,
        customer_phone, shipping_address, shipping_city, shipping_country,
        shipping_postal_code, shipping_method, shipping_cost, payment_method,
        billing_same_as_shipping, billing_address, subtotal, total_amount,
        items, newsletter_subscription, notes
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        order_number,
        customer_email,
        customer_first_name,
        customer_last_name,
        customer_phone,
        shipping_address,
        shipping_city,
        shipping_country,
        shipping_postal_code || null,
        shipping_method,
        shipping_cost,
        payment_method,
        billing_same_as_shipping,
        billing_address || '',
        subtotal,
        total_amount,
        JSON.stringify(items),
        newsletter_subscription,
        notes || ''
      ]
    );

    res.status(201).json({
      message: "Order created successfully",
      order_id: result.insertId,
      order_number: order_number
    });
  } catch (error) {
    console.error("Order creation error:", error);
    res.status(500).json({ message: "Server error", error: error.message });
  }
});

// Get all orders (for admin)
app.get("/api/orders", authenticateAdmin, async (req, res) => {
  try {
    const [rows] = await pool.query(
      "SELECT * FROM orders ORDER BY created_at DESC"
    );
    res.json(rows);
  } catch (error) {
    console.error("Get orders error:", error);
    res.status(500).json({ message: "Server error" });
  }
});



// Update order status (admin)
app.put("/api/orders/:id/status", authenticateAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;

    const validStatuses = ['pending', 'processing', 'shipped', 'delivered', 'cancelled'];
    if (!validStatuses.includes(status)) {
      return res.status(400).json({ message: "Invalid status" });
    }

    const [result] = await pool.query(
      "UPDATE orders SET order_status = ? WHERE id = ?",
      [status, id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ message: "Order not found" });
    }

    res.json({ message: "Order status updated successfully" });
  } catch (error) {
    console.error("Update order error:", error);
    res.status(500).json({ message: "Server error" });
  }
});

// Get order by order number (for customers)
app.get("/api/orders/number/:orderNumber", async (req, res) => {
  try {
    const { orderNumber } = req.params;
    const [rows] = await pool.query(
      "SELECT * FROM orders WHERE order_number = ?",
      [orderNumber]
    );

    if (rows.length === 0) {
      return res.status(404).json({ message: "Order not found" });
    }

    res.json(rows[0]);
  } catch (error) {
    console.error("Get order by number error:", error);
    res.status(500).json({ message: "Server error" });
  }
});

// Delete order (admin only)
app.delete("/api/orders/:id", authenticateAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    // First check if order exists
    const [checkRows] = await pool.query(
      "SELECT id, order_number FROM orders WHERE id = ?",
      [id]
    );

    if (checkRows.length === 0) {
      return res.status(404).json({ message: "Order not found" });
    }

    const orderNumber = checkRows[0].order_number;

    // Delete the order
    const [result] = await pool.query(
      "DELETE FROM orders WHERE id = ?",
      [id]
    );

    if (result.affectedRows === 0) {
      return res.status(500).json({ message: "Failed to delete order" });
    }

    res.json({ 
      message: `Order #${orderNumber} deleted successfully`,
      order_number: orderNumber
    });
  } catch (error) {
    console.error("Delete order error:", error);
    
    // Handle foreign key constraint error if using order_items table
    if (error.code === 'ER_ROW_IS_REFERENCED_2') {
      return res.status(400).json({ 
        message: "Cannot delete order because it has related items. Delete order_items first."
      });
    }
    
    res.status(500).json({ message: "Server error" });
  }
});

/* ================= SERVER ================= */

const PORT = process.env.PORT || 5000;

app.listen(PORT, async () => {
  try {
    await pool.query("SELECT 1");
    console.log("MySQL connected ✅");
    console.log(`Server running on port ${PORT}`);
  } catch (error) {
    console.error("MySQL connection failed ❌", error.message);
  }
});
