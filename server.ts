import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import fs from "fs/promises";
import multer from "multer";
import crypto from "crypto";
import mongoose from "mongoose";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import dotenv from "dotenv";

dotenv.config();

const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET || "fallback_secret_keep_it_secure";

// MongoDB Connection with Error Handling
const connectDB = async () => {
  if (!MONGODB_URI) {
    console.error("❌ MONGODB_URI is not defined in .env. Skipping MongoDB connection.");
    return;
  }
  try {
    await mongoose.connect(MONGODB_URI);
    console.log("✅ Connected to MongoDB");
  } catch (err) {
    console.error("❌ MongoDB connection error:", err);
  }
};

interface IAdmin extends mongoose.Document {
  username: string;
  password: string;
  name: string;
  role: string;
}

const AdminSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  name: { type: String, required: true },
  role: { type: String, default: "admin" }
}, { timestamps: true });

AdminSchema.pre<IAdmin>("save", async function() {
  if (this.isModified("password")) {
    this.password = await bcrypt.hash(this.password, 10);
  }
});

const Admin = (mongoose.models.Admin as mongoose.Model<IAdmin>) || mongoose.model<IAdmin>("Admin", AdminSchema);

// User Schema & Model (Regular Users)
interface IUser extends mongoose.Document {
  phone: string;
  password: string;
  name: string;
  role: string;
  isVerified: boolean;
  verificationCode?: string;
}

const UserSchema = new mongoose.Schema({
  phone: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  name: { type: String, required: true },
  role: { type: String, default: "user" },
  isVerified: { type: Boolean, default: false },
  verificationCode: { type: String }
}, { timestamps: true });

UserSchema.pre<IUser>("save", async function() {
  if (this.isModified("password")) {
    this.password = await bcrypt.hash(this.password, 10);
  }
});

const User = (mongoose.models.User as mongoose.Model<IUser>) || mongoose.model<IUser>("User", UserSchema);

// Auth Middleware (General)
const authMiddleware = (req: any, res: any, next: any) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "غير مصرح لك بالدخول" });

  try {
    const decoded: any = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: "جلسة منتهية أو غير صالحة" });
  }
};

// Strict Admin Middleware
const adminOnly = (req: any, res: any, next: any) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "غير مصرح لك بالدخول" });

  try {
    const decoded: any = jwt.verify(token, JWT_SECRET);
    if (decoded.role !== "admin") {
      return res.status(403).json({ error: "هذه الصلاحية للمسؤولين فقط" });
    }
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: "جلسة منتهية أو غير صالحة" });
  }
};

async function startServer() {
  await connectDB();
  
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  const UPLOADS_DIR = path.join(process.cwd(), "public", "uploads");
  const DATA_FILE = path.join(process.cwd(), "db.json");

  // Ensure directories exist
  await fs.mkdir(UPLOADS_DIR, { recursive: true });

  // Multer setup
  const storage = multer.diskStorage({
    destination: (req, file, cb) => {
      cb(null, UPLOADS_DIR);
    },
    filename: (req, file, cb) => {
      const uniqueSuffix = Date.now() + "-" + Math.round(Math.random() * 1e9);
      cb(null, uniqueSuffix + path.extname(file.originalname));
    },
  });
  const upload = multer({ storage });

  // Fallback DB logic for items not yet in MongoDB (optional, but keep for now to avoid breaking existing UI)
  async function getDB() {
    try {
      const data = await fs.readFile(DATA_FILE, "utf-8");
      return JSON.parse(data);
    } catch {
      return { products: [], orders: [], users: [], nextProductId: 1 };
    }
  }

  async function saveDB(data: any) {
    await fs.writeFile(DATA_FILE, JSON.stringify(data, null, 2));
  }

  // --- Admin Auth Routes ---

  // Admin Login
  app.post("/api/admin/login", async (req, res) => {
    const { username, password } = req.body;
    try {
      const admin = await Admin.findOne({ username });
      if (!admin) return res.status(401).json({ error: "اسم المستخدم أو كلمة المرور خاطئة" });

      const isMatch = await bcrypt.compare(password, admin.password);
      if (!isMatch) return res.status(401).json({ error: "اسم المستخدم أو كلمة المرور خاطئة" });

      const token = jwt.sign({ id: admin._id, username: admin.username, role: "admin" }, JWT_SECRET, { expiresIn: "12h" });
      res.json({ token, admin: { username: admin.username, name: admin.name, role: "admin" } });
    } catch (err) {
      res.status(500).json({ error: "حدث خطأ في الخادم" });
    }
  });

  // Change Password
  app.post("/api/admin/change-password", adminOnly, async (req: any, res) => {
    const { oldPassword, newPassword } = req.body;
    try {
      const admin = await Admin.findById(req.admin.id);
      if (!admin) return res.status(404).json({ error: "المسؤول غير موجود" });

      const isMatch = await bcrypt.compare(oldPassword, admin.password);
      if (!isMatch) return res.status(400).json({ error: "كلمة المرور القديمة غير صحيحة" });

      admin.password = newPassword; // Pre-save hook will hash it
      await admin.save();
      res.json({ message: "تم تغيير كلمة المرور بنجاح" });
    } catch (err) {
      res.status(500).json({ error: "حدث خطأ أثناء تغيير كلمة المرور" });
    }
  });

  // Add New Admin
  app.post("/api/admin/add", adminOnly, async (req, res) => {
    const { username, password, name } = req.body;
    try {
      const existing = await Admin.findOne({ username });
      if (existing) return res.status(400).json({ error: "اسم المستخدم موجود مسبقاً" });

      const newAdmin = new Admin({ username, password, name });
      await newAdmin.save();
      res.json({ message: "تم إضافة مسؤول جديد بنجاح", admin: { username: newAdmin.username, name: newAdmin.name } });
    } catch (err) {
      res.status(500).json({ error: "حدث خطأ أثناء إضافة المسؤول" });
    }
  });

  // Get All Admins
  app.get("/api/admin/list", adminOnly, async (req, res) => {
    try {
      const admins = await Admin.find({}, { password: 0 }); // Exclude passwords
      res.json(admins);
    } catch (err) {
      res.status(500).json({ error: "حدث خطأ أثناء جلب قائمة المسؤولين" });
    }
  });

  // Delete Admin
  app.delete("/api/admin/:username", adminOnly, async (req, res) => {
    try {
      const deleted = await Admin.findOneAndDelete({ username: req.params.username });
      if (!deleted) return res.status(404).json({ error: "المسؤول غير موجود" });
      res.json({ message: "تم حذف المسؤول بنجاح" });
    } catch (err) {
      res.status(500).json({ error: "حدث خطأ أثناء حذف المسؤول" });
    }
  });

  // Seed Admin (for testing if DB is empty)
  app.post("/api/admin/seed", async (req, res) => {
    if (process.env.NODE_ENV === "production") return res.status(403).send();
    try {
      const count = await Admin.countDocuments();
      if (count === 0) {
        const seedAdmin = new Admin({ username: "admin", password: "password123", name: "فرعون الرئيسي" });
        await seedAdmin.save();
        return res.json({ message: "Seed admin created (admin / password123)" });
      }
      res.json({ message: "DB already has admins" });
    } catch (err) {
      res.status(500).json({ error: "Seed failed" });
    }
  });

  // --- Regular User Auth Routes (MongoDB) ---

  app.post("/api/auth/register", async (req, res) => {
    const { name, phone, password } = req.body;
    try {
      const existing = await User.findOne({ phone });
      if (existing) return res.status(400).json({ error: "رقم الهاتف مسجل بالفعل" });

      const verificationCode = Math.floor(100000 + Math.random() * 900000).toString();
      const newUser = new User({ 
        name, 
        phone, 
        password, 
        role: "user", 
        isVerified: false, 
        verificationCode 
      });
      await newUser.save();

      console.log(`\n--- VERIFICATION CODE FOR ${phone} ---`);
      console.log(`CODE: ${verificationCode}`);
      console.log(`------------------------------------\n`);

      res.json({ message: "تم التسجيل بنجاح، يرجى تفعيل الحساب", phone });
    } catch (err) {
      res.status(500).json({ error: "حدث خطأ أثناء التسجيل" });
    }
  });

  app.post("/api/auth/verify", async (req, res) => {
    const { phone, code } = req.body;
    try {
      const user = await User.findOne({ phone });
      if (!user) return res.status(404).json({ error: "المستخدم غير موجود" });

      if (user.verificationCode !== code) {
        return res.status(400).json({ error: "كود التحقق غير صحيح" });
      }

      user.isVerified = true;
      user.verificationCode = undefined;
      await user.save();

      const token = jwt.sign({ id: user._id, phone: user.phone, role: "user" }, JWT_SECRET, { expiresIn: "30d" });
      res.json({ 
        message: "تم تفعيل الحساب بنجاح", 
        token, 
        user: { id: user._id, name: user.name, phone: user.phone, role: user.role } 
      });
    } catch (err) {
      res.status(500).json({ error: "حدث خطأ أثناء التفعيل" });
    }
  });

  app.post("/api/auth/login", async (req, res) => {
    const { identifier, password } = req.body;
    try {
      const user = await User.findOne({ phone: identifier });
      if (!user) return res.status(401).json({ error: "بيانات الدخول غير صحيحة" });

      const isMatch = await bcrypt.compare(password, user.password);
      if (!isMatch) return res.status(401).json({ error: "بيانات الدخول غير صحيحة" });

      if (!user.isVerified) {
        return res.status(403).json({ error: "الحساب غير مفعل. يرجى إكمال عملية التحقق", needsVerification: true, phone: user.phone });
      }

      const token = jwt.sign({ id: user._id, phone: user.phone, role: "user" }, JWT_SECRET, { expiresIn: "30d" });
      res.json({ token, user: { id: user._id, name: user.name, phone: user.phone, role: user.role } });
    } catch (err) {
      res.status(500).json({ error: "حدث خطأ في الخادم" });
    }
  });

  // API Routes
  app.use("/uploads", express.static(UPLOADS_DIR));

  app.post("/api/upload", adminOnly, upload.array("images", 10), (req, res) => {
    const files = req.files as Express.Multer.File[];
    const urls = files.map(file => `/uploads/${file.filename}`);
    res.json({ urls });
  });

  app.get("/api/products", async (req, res) => {
    const db = await getDB();
    const now = new Date().toISOString();
    let changed = false;

    const updatedProducts = db.products.map((p: any) => {
      if (p.onSale && p.saleExpiry && p.saleExpiry < now) {
        changed = true;
        return { ...p, onSale: false, salePrice: undefined, saleExpiry: undefined };
      }
      return p;
    });

    if (changed) {
      db.products = updatedProducts;
      await saveDB(db);
    }

    res.json(db.products);
  });

  app.post("/api/products", adminOnly, async (req, res) => {
    const db = await getDB();
    const newProduct = { 
      ...req.body, 
      id: db.nextProductId.toString(),
      displayId: `#${db.nextProductId}`
    };
    db.products.unshift(newProduct);
    db.nextProductId++;
    await saveDB(db);
    res.json(newProduct);
  });

  app.put("/api/products/:id", adminOnly, async (req, res) => {
    const db = await getDB();
    const index = db.products.findIndex((p: any) => p.id === req.params.id);
    if (index !== -1) {
      db.products[index] = { ...db.products[index], ...req.body };
      await saveDB(db);
      res.json(db.products[index]);
    } else {
      res.status(404).json({ error: "Product not found" });
    }
  });

  app.delete("/api/products/:id", adminOnly, async (req, res) => {
    const db = await getDB();
    db.products = db.products.filter((p: any) => p.id !== req.params.id);
    // Re-index display IDs
    db.products.reverse().forEach((p: any, i: number) => {
      p.displayId = `#${i + 1}`;
    });
    db.products.reverse();
    await saveDB(db);
    res.json({ success: true });
  });

  app.post("/api/batch-update-prices", adminOnly, async (req, res) => {
    const { amount, categories } = req.body;
    const db = await getDB();
    db.products = db.products.map((p: any) => {
      const isTargetCategory = !categories || categories.length === 0 || categories.includes(p.category);
      if (isTargetCategory) {
        return {
          ...p,
          price: Math.max(0, parseFloat(p.price) + parseFloat(amount)).toString()
        };
      }
      return p;
    });
    await saveDB(db);
    res.json({ success: true });
  });

  app.get("/api/orders", adminOnly, async (req, res) => {
    const db = await getDB();
    res.json(db.orders);
  });

  app.post("/api/orders", async (req, res) => {
    const db = await getDB();
    const newOrder = { 
      ...req.body, 
      id: Date.now().toString(), 
      date: new Date().toISOString(),
      status: "new" 
    };

    // Decrease stock
    if (newOrder.products && Array.isArray(newOrder.products)) {
      newOrder.products.forEach((orderItem: any) => {
        const product = db.products.find((p: any) => p.id === orderItem.id);
        if (product) {
          product.stock = Math.max(0, (product.stock || 0) - 1);
        }
      });
    }

    db.orders.unshift(newOrder);
    await saveDB(db);
    res.json(newOrder);
  });

  app.put("/api/orders/:id", adminOnly, async (req, res) => {
    const db = await getDB();
    const index = db.orders.findIndex((o: any) => o.id === req.params.id);
    if (index !== -1) {
      const oldStatus = db.orders[index].status;
      const newStatus = req.body.status;

      // If order is being rejected, restore stock
      if (newStatus === "rejected" && oldStatus !== "rejected") {
        if (db.orders[index].products && Array.isArray(db.orders[index].products)) {
          db.orders[index].products.forEach((orderItem: any) => {
            const product = db.products.find((p: any) => p.id === (orderItem.id || orderItem.productId));
            if (product) {
              product.stock = (product.stock || 0) + 1;
            }
          });
        }
      } 
      // If order is moved AWAY from rejected back to active, decrease stock again
      else if (oldStatus === "rejected" && newStatus !== "rejected") {
        if (db.orders[index].products && Array.isArray(db.orders[index].products)) {
          db.orders[index].products.forEach((orderItem: any) => {
            const product = db.products.find((p: any) => p.id === (orderItem.id || orderItem.productId));
            if (product) {
              product.stock = Math.max(0, (product.stock || 0) - 1);
            }
          });
        }
      }

      db.orders[index].status = newStatus;
      db.orders[index].updatedAt = new Date().toISOString();
      await saveDB(db);
      res.json(db.orders[index]);
    } else {
      res.status(404).json({ error: "Order not found" });
    }
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();

