// server.js (Yuvan backend)
const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const shortid = require('shortid');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET || 'yuvan_jwt_secret';

app.use(express.json());
app.use(cors());

const { Schema } = mongoose;

const userSchema = new Schema({
  name: String,
  email: { type: String, unique: true, required: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['admin','staff','vendor','customer'], default: 'customer' },
  vendorCode: { type: String, default: null },
  branch: { type: String, default: null },
  balance: { type: Number, default: 0 }
}, { timestamps: true });

const productSchema = new Schema({
  sku: { type: String, unique: true, required: true },
  name: String,
  description: String,
  price: Number,
  totalStock: { type: Number, default: 0 }
}, { timestamps: true });

const inventorySchema = new Schema({
  sku: { type: String, required: true, index: true },
  vendorCode: { type: String, required: true, index: true },
  qty: { type: Number, default: 0 }
}, { timestamps: true });

const billSchema = new Schema({
  billId: { type: String, unique: true },
  sku: String,
  productName: String,
  vendorCode: String,
  customerName: String,
  amount: Number,
  qty: Number,
  total: Number,
  paymentStatus: { type: String, enum: ['paid','pending'], default: 'pending' },
  createdBy: String
}, { timestamps: true });

const transferSchema = new Schema({
  transferId: { type: String, unique: true },
  fromVendor: String,
  toVendor: String,
  sku: String,
  qty: Number,
  remark: String,
  createdBy: String
}, { timestamps: true });

const User = mongoose.model('User', userSchema);
const Product = mongoose.model('Product', productSchema);
const Inventory = mongoose.model('Inventory', inventorySchema);
const Bill = mongoose.model('Bill', billSchema);
const Transfer = mongoose.model('Transfer', transferSchema);

const MONGO_URI = process.env.MONGODB_URI;
if(!MONGO_URI){ console.error('MONGODB_URI not set. Exiting.'); process.exit(1); }
mongoose.connect(MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(()=> console.log('✅ MongoDB connected'))
  .catch(err=> { console.error('❌ MongoDB connection error:', err.message); process.exit(1);} );

async function hashPassword(p){ return bcrypt.hash(p, 10); }
async function comparePassword(p, h){ return bcrypt.compare(p, h); }
function genToken(user){ return jwt.sign({ id: user._id, role: user.role, email: user.email }, JWT_SECRET, { expiresIn: '7d' }); }

function authMiddleware(req,res,next){
  const auth = req.headers.authorization;
  if(!auth) return res.status(401).json({ error: 'No token' });
  const token = auth.split(' ')[1];
  try{ const data = jwt.verify(token, JWT_SECRET); req.user = data; next(); }catch(e){ return res.status(401).json({ error: 'Invalid token' }); }
}
function adminOnly(req,res,next){ if(req.user && req.user.role === 'admin') return next(); return res.status(403).json({ error: 'Admin only' }); }

async function ensureAdmin(){ try{ const adminEmail = process.env.ADMIN_EMAIL; const adminPass = process.env.ADMIN_PASS; if(!adminEmail||!adminPass){ console.log('Admin env not set'); return; } const ex = await User.findOne({ email: adminEmail }); if(ex){ if(ex.role!=='admin'){ ex.role='admin'; await ex.save(); } console.log('Admin exists'); return; } const hashed = await hashPassword(adminPass); const admin = new User({ name: 'Admin', email: adminEmail, password: hashed, role: 'admin' }); await admin.save(); console.log('✅ Admin created'); }catch(e){ console.error('Admin create error', e); } }
ensureAdmin();

app.post('/api/register', async (req,res)=>{ try{ const { name,email,password } = req.body; if(!email||!password) return res.status(400).json({ error: 'Missing' }); const exists = await User.findOne({ email }); if(exists) return res.status(400).json({ error: 'User exists' }); const hashed = await hashPassword(password); const user = new User({ name, email, password: hashed, role: 'customer' }); await user.save(); res.json({ message: 'Registered' }); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.post('/api/login', async (req,res)=>{ try{ const { email,password } = req.body; if(!email||!password) return res.status(400).json({ error: 'Missing' }); const user = await User.findOne({ email }); if(!user) return res.status(401).json({ error: 'Invalid' }); const ok = await comparePassword(password, user.password); if(!ok) return res.status(401).json({ error: 'Invalid' }); const token = genToken(user); res.json({ message: 'Login success', token, user: { email: user.email, role: user.role, vendorCode: user.vendorCode, name: user.name } }); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.post('/api/admin/create-user', authMiddleware, adminOnly, async (req,res)=>{ try{ const { name,email,password,role,vendorCode,branch } = req.body; if(!email||!password||!role) return res.status(400).json({ error: 'Missing' }); const ex = await User.findOne({ email }); if(ex) return res.status(400).json({ error: 'Exists' }); const hashed = await hashPassword(password); const vcode = role==='vendor' ? (vendorCode || ('V-'+shortid.generate())) : (role==='staff' ? (vendorCode||null) : null); const user = new User({ name, email, password: hashed, role, vendorCode: vcode, branch: branch||null }); await user.save(); res.json({ message: 'User created', user: { email: user.email, role: user.role, vendorCode: user.vendorCode } }); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.post('/api/admin/product', authMiddleware, adminOnly, async (req,res)=>{ try{ const { sku,name,description,price,initialStock } = req.body; if(!sku||!name) return res.status(400).json({ error: 'Missing' }); const p = await Product.findOne({ sku }); if(p) return res.status(400).json({ error: 'SKU exists' }); const prod = new Product({ sku,name,description,price:Number(price||0),totalStock:Number(initialStock||0) }); await prod.save(); res.json({ message: 'Product created', product: prod }); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.post('/api/admin/inventory/add', authMiddleware, adminOnly, async (req,res)=>{ try{ const { sku,vendorCode,qty } = req.body; if(!sku||!vendorCode||!qty) return res.status(400).json({ error: 'Missing' }); const prod = await Product.findOne({ sku }); if(!prod) return res.status(404).json({ error: 'Product not found' }); prod.totalStock = (prod.totalStock||0)+Number(qty); await prod.save(); const inv = await Inventory.findOneAndUpdate({ sku,vendorCode }, { $inc: { qty: Number(qty) } }, { new:true,upsert:true }); res.json({ message: 'Inventory updated', inventory: inv, product: prod }); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.post('/api/transfer', authMiddleware, async (req,res)=>{ try{ const { fromVendor,toVendor,sku,qty,remark } = req.body; if(!fromVendor||!toVendor||!sku||!qty) return res.status(400).json({ error: 'Missing' }); if(req.user.role!=='admin'){ const caller = await User.findOne({ email: req.user.email }); if(!caller) return res.status(401).json({ error: 'Unauthorized' }); if((caller.role==='vendor'||caller.role==='staff') && caller.vendorCode!==fromVendor) return res.status(403).json({ error: 'Not allowed' }); } const fromInv = await Inventory.findOne({ sku, vendorCode: fromVendor }); if(!fromInv || (fromInv.qty||0) < qty) return res.status(400).json({ error: 'Insufficient stock' }); fromInv.qty -= Number(qty); await fromInv.save(); const toInv = await Inventory.findOneAndUpdate({ sku, vendorCode: toVendor }, { $inc: { qty: Number(qty) } }, { new:true,upsert:true }); const tr = new Transfer({ transferId: 'T-'+shortid.generate(), fromVendor, toVendor, sku, qty: Number(qty), remark: remark||'', createdBy: req.user.email }); await tr.save(); res.json({ message: 'Transfer completed', transfer: tr, fromInv, toInv }); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.post('/api/bill', authMiddleware, async (req,res)=>{ try{ const { sku,customerName,qty,paymentStatus } = req.body; if(!sku||!qty) return res.status(400).json({ error: 'Missing' }); const caller = await User.findOne({ email: req.user.email }); if(!caller) return res.status(401).json({ error: 'Unauthorized' }); if(caller.role==='customer') return res.status(403).json({ error: 'Customers cannot create bills' }); const vendorCode = caller.vendorCode; const inv = await Inventory.findOne({ sku, vendorCode }); if(!inv || (inv.qty||0) < qty) return res.status(400).json({ error: 'Insufficient stock' }); inv.qty -= Number(qty); await inv.save(); const prod = await Product.findOne({ sku }); if(prod){ prod.totalStock = Math.max(0, (prod.totalStock||0) - Number(qty)); await prod.save(); } const price = (prod && prod.price) ? prod.price : 0; const total = Number(qty) * Number(price); const bill = new Bill({ billId: 'B-'+shortid.generate(), sku, productName: prod?prod.name:sku, vendorCode, customerName: customerName||'Walk-in', amount: price, qty: Number(qty), total, paymentStatus: paymentStatus||'paid', createdBy: req.user.email }); await bill.save(); res.json({ message: 'Bill created', bill }); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.get('/api/inventory/my', authMiddleware, async (req,res)=>{ try{ const caller = await User.findOne({ email: req.user.email }); if(!caller) return res.status(401).json({ error: 'Unauthorized' }); if(caller.role==='admin'){ const all = await Inventory.find().sort({ vendorCode:1, sku:1 }); return res.json(all); } const inv = await Inventory.find({ vendorCode: caller.vendorCode }); return res.json(inv); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.get('/api/admin/reports/sales-by-vendor', authMiddleware, async (req,res)=>{ try{ if(req.user.role!=='admin') return res.status(403).json({ error: 'Admin only' }); const pipeline = [ { $group: { _id: "$vendorCode", totalSales: { $sum: "$total" }, totalQty: { $sum: "$qty" }, count: { $sum: 1 } } }, { $sort: { totalSales: -1 } } ]; const agg = await Bill.aggregate(pipeline); return res.json(agg); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.get('/api/admin/vendor/:vendorCode/bills', authMiddleware, async (req,res)=>{ try{ if(req.user.role!=='admin') return res.status(403).json({ error: 'Admin only' }); const vendor = req.params.vendorCode; const bills = await Bill.find({ vendorCode: vendor }).sort({ createdAt: -1 }); return res.json(bills); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.get('/api/admin/users', authMiddleware, async (req,res)=>{ try{ if(req.user.role!=='admin') return res.status(403).json({ error: 'Admin only' }); const users = await User.find().select('-password').sort({ role:1, createdAt:-1 }); return res.json(users); }catch(e){ console.error(e); res.status(500).json({ error: 'Server error' }); } });

app.get('/', (req,res)=> res.send('✅ Yuvan backend OK'));
app.listen(PORT, ()=> console.log('🚀 Server running on port', PORT));
