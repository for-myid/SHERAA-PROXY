const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = path.join(__dirname, 'public');
const dataDir = path.join(__dirname, 'data');
const dbFile = path.join(dataDir, 'database.json');

if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

const secretFile = path.join(dataDir, '.session-secret');
let secret = process.env.SESSION_SECRET;

if (!secret) {
  if (!fs.existsSync(secretFile)) {
    fs.writeFileSync(secretFile, crypto.randomBytes(48).toString('hex'));
  }
  secret = fs.readFileSync(secretFile, 'utf8').trim();
}
const adminEmail = (process.env.ADMIN_EMAIL || '').toLowerCase();
const adminPassword = process.env.ADMIN_PASSWORD || '';

if (!secret || !adminEmail || adminPassword.length < 12) {
  console.error('Isi SESSION_SECRET, ADMIN_EMAIL, dan ADMIN_PASSWORD (minimal 12 karakter).');
  process.exit(1);
}

const initialDB = {
  users: [],
  orders: [],
  packages: [
    { id: 'day1', name: '1 Hari', days: 1, price: 5000, active: true },
    { id: 'day7', name: '7 Hari', days: 7, price: 20000, active: true },
    { id: 'day30', name: '30 Hari', days: 30, price: 60000, active: true }
  ],
  settings: {
    siteName: 'SHERAA PROXY',
    bio: 'Platform IP Lookup dan Generator.',
    caption: 'Selamat datang di SHERAA PROXY.',
    warning: 'Gunakan layanan secara bertanggung jawab.',
    terms: 'Pengguna wajib mematuhi ketentuan layanan.',
    paymentEnabled: false,
    paymentInstructions: 'Hubungi admin untuk informasi pembayaran.'
  }
};

if (!fs.existsSync(dbFile)) {
  fs.writeFileSync(dbFile, JSON.stringify(initialDB, null, 2));
}

function readDB() {
  return JSON.parse(fs.readFileSync(dbFile, 'utf8'));
}

function writeDB(db) {
  fs.writeFileSync(dbFile, JSON.stringify(db, null, 2));
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

function verifyPassword(password, salt, hash) {
  const actual = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, 'hex');
  return actual.length === expected.length &&
    crypto.timingSafeEqual(actual, expected);
}

function makeToken(user) {
  const payload = Buffer.from(JSON.stringify({
    id: user.id,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  })).toString('base64url');

  const signature = crypto.createHmac('sha256', secret)
    .update(payload).digest('base64url');

  return payload + '.' + signature;
}

function getUser(req, db) {
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/sheraa_session=([^;]+)/);
  if (!match) return null;

  const parts = match[1].split('.');
  if (parts.length !== 2) return null;

  const expected = crypto.createHmac('sha256', secret)
    .update(parts[0]).digest('base64url');

  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
    if (payload.exp < Date.now()) return null;
    return db.users.find(u => u.id === payload.id) || null;
  } catch {
    return null;
  }
}

function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    role: user.role,
    activeUntil: user.activeUntil || null,
    createdAt: user.createdAt
  };
}

function send(res, status, data, extra = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extra
  });
  res.end(JSON.stringify(data));
}

function cookie(token, maxAge = 604800) {
  return `sheraa_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAge}` +
    (process.env.NODE_ENV === 'production' ? '; Secure' : '');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 100000) {
        reject(new Error('Data terlalu besar'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { reject(new Error('Format JSON tidak valid')); }
    });
    req.on('error', reject);
  });
}

function active(user) {
  return user.role === 'admin' ||
    (user.activeUntil && new Date(user.activeUntil).getTime() > Date.now());
}

function requireAdmin(user) {
  return user && user.role === 'admin';
}

function initAdmin() {
  const db = readDB();
  let user = db.users.find(u => u.email === adminEmail);

  if (!user) {
    const password = hashPassword(adminPassword);
    db.users.push({
      id: crypto.randomUUID(),
      email: adminEmail,
      ...password,
      role: 'admin',
      createdAt: new Date().toISOString()
    });
    writeDB(db);
  } else if (user.role !== 'admin') {
    user.role = 'admin';
    writeDB(db);
  }
}
initAdmin();

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const db = readDB();
  const user = getUser(req, db);
  const method = req.method;

  try {
    if (url.pathname.startsWith('/api/')) {
      if (method === 'POST' && url.pathname === '/api/register') {
        const body = await readBody(req);
        const email = String(body.email || '').trim().toLowerCase();
        const password = String(body.password || '');

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
          return send(res, 400, { message: 'Email tidak valid' });
        if (password.length < 10)
          return send(res, 400, { message: 'Password minimal 10 karakter' });
        if (db.users.some(u => u.email === email))
          return send(res, 409, { message: 'Email sudah terdaftar' });

        const credentials = hashPassword(password);
        const newUser = {
          id: crypto.randomUUID(),
          email,
          ...credentials,
          role: 'user',
          createdAt: new Date().toISOString(),
          activeUntil: null
        };

        db.users.push(newUser);
        writeDB(db);

        return send(res, 201, { message: 'Pendaftaran berhasil. Silakan login.' });
      }

      if (method === 'POST' && url.pathname === '/api/login') {
        const body = await readBody(req);
        const email = String(body.email || '').trim().toLowerCase();
        const password = String(body.password || '');
        const found = db.users.find(u => u.email === email);

        if (!found || !verifyPassword(password, found.salt, found.hash))
          return send(res, 401, { message: 'Email atau password salah' });

        return send(res, 200, {
          message: 'Login berhasil',
          user: publicUser(found)
        }, { 'Set-Cookie': cookie(makeToken(found)) });
      }

      if (method === 'POST' && url.pathname === '/api/logout') {
        return send(res, 200, { message: 'Logout berhasil' }, {
          'Set-Cookie': cookie('', 0)
        });
      }

      if (method === 'GET' && url.pathname === '/api/me') {
        if (!user) return send(res, 401, { message: 'Silakan login' });
        return send(res, 200, {
          user: publicUser(user),
          active: active(user)
        });
      }

      if (method === 'GET' && url.pathname === '/api/public') {
        return send(res, 200, {
          site: db.settings,
          packages: db.packages.filter(p => p.active)
        });
      }

      if (method === 'GET' && url.pathname === '/api/my-orders') {
        if (!user) return send(res, 401, { message: 'Silakan login' });

        const orders = db.orders
          .filter(order => order.userId === user.id)
          .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
          .map(order => {
            const pack = db.packages.find(p => p.id === order.packageId);
            return {
              id: order.id,
              packageName: pack?.name || 'Paket tidak ditemukan',
              amount: order.amount,
              status: order.status,
              createdAt: order.createdAt,
              approvedAt: order.approvedAt || null
            };
          });

        return send(res, 200, { orders });
      }

      if (method === 'POST' && url.pathname === '/api/orders') {
        if (!user) return send(res, 401, { message: 'Silakan login' });

        const body = await readBody(req);
        const pack = db.packages.find(p => p.id === body.packageId && p.active);
        if (!pack) return send(res, 400, { message: 'Paket tidak tersedia' });

        if (!db.settings.paymentEnabled) {
          const start = user.activeUntil && new Date(user.activeUntil) > new Date()
            ? new Date(user.activeUntil) : new Date();
          start.setDate(start.getDate() + pack.days);
          user.activeUntil = start.toISOString();
          writeDB(db);
          return send(res, 200, { message: 'Akses gratis berhasil diaktifkan', activeUntil: user.activeUntil });
        }

        const order = {
          id: crypto.randomUUID(),
          userId: user.id,
          packageId: pack.id,
          amount: pack.price,
          status: 'pending',
          createdAt: new Date().toISOString()
        };
        db.orders.push(order);
        writeDB(db);
        return send(res, 201, {
          message: 'Pesanan dibuat. Ikuti instruksi pembayaran.',
          order,
          instructions: db.settings.paymentInstructions
        });
      }

      if (method === 'GET' && url.pathname === '/api/generator-access') {
        if (!user) return send(res, 401, { message: 'Silakan login' });
        if (!active(user)) return send(res, 403, { message: 'Paket tidak aktif atau sudah kedaluwarsa' });
        return send(res, 200, { allowed: true });
      }

      if (url.pathname.startsWith('/api/admin/')) {
        if (!requireAdmin(user))
          return send(res, 403, { message: 'Akses admin ditolak' });

        if (method === 'GET' && url.pathname === '/api/admin/data') {
          return send(res, 200, {
            users: db.users.map(publicUser),
            orders: db.orders,
            packages: db.packages,
            settings: db.settings
          });
        }

        if (method === 'POST' && url.pathname === '/api/admin/settings') {
          const body = await readBody(req);
          const allowed = [
            'siteName', 'bio', 'caption', 'warning',
            'terms', 'paymentEnabled', 'paymentInstructions'
          ];
          for (const key of allowed) {
            if (body[key] !== undefined) db.settings[key] = body[key];
          }
          writeDB(db);
          return send(res, 200, { message: 'Pengaturan disimpan' });
        }

        if (method === 'POST' && url.pathname === '/api/admin/packages') {
          const body = await readBody(req);
          const pack = db.packages.find(p => p.id === body.id);
          if (!pack) return send(res, 404, { message: 'Paket tidak ditemukan' });

          if (body.name !== undefined) pack.name = String(body.name).slice(0, 50);
          if (body.days !== undefined && Number.isInteger(Number(body.days)) && Number(body.days) > 0)
            pack.days = Number(body.days);
          if (body.price !== undefined && Number.isFinite(Number(body.price)) && Number(body.price) >= 0)
            pack.price = Number(body.price);
          if (body.active !== undefined) pack.active = Boolean(body.active);

          writeDB(db);
          return send(res, 200, { message: 'Paket diperbarui' });
        }

        if (method === 'POST' && url.pathname === '/api/admin/orders/approve') {
          const body = await readBody(req);
          const order = db.orders.find(o => o.id === body.orderId);
          if (!order || order.status !== 'pending')
            return send(res, 404, { message: 'Pesanan tidak ditemukan atau sudah diproses' });

          const target = db.users.find(u => u.id === order.userId);
          const pack = db.packages.find(p => p.id === order.packageId);
          if (!target || !pack)
            return send(res, 400, { message: 'Data pesanan tidak lengkap' });

          const start = target.activeUntil && new Date(target.activeUntil) > new Date()
            ? new Date(target.activeUntil) : new Date();
          start.setDate(start.getDate() + pack.days);
          target.activeUntil = start.toISOString();
          order.status = 'approved';
          order.approvedAt = new Date().toISOString();
          writeDB(db);
          return send(res, 200, { message: 'Pembayaran disetujui dan paket diaktifkan' });
        }

        if (method === 'POST' && url.pathname === '/api/admin/users/extend') {
          const body = await readBody(req);
          const target = db.users.find(u => u.id === body.userId);
          const days = Number(body.days);
          if (!target || !Number.isInteger(days) || days < 1)
            return send(res, 400, { message: 'Pengguna atau durasi tidak valid' });

          const start = target.activeUntil && new Date(target.activeUntil) > new Date()
            ? new Date(target.activeUntil) : new Date();
          start.setDate(start.getDate() + days);
          target.activeUntil = start.toISOString();
          writeDB(db);
          return send(res, 200, { message: 'Masa aktif ditambahkan' });
        }

        return send(res, 404, { message: 'Endpoint admin tidak ditemukan' });
      }

      if (url.pathname === '/api/lookup' && method === 'GET') {
        if (!user) return send(res, 401, { message: 'Silakan login' });
        if (!active(user)) return send(res, 403, { message: 'Paket tidak aktif atau kedaluwarsa' });

        const ip = url.searchParams.get('ip') || '';
        const valid =
          /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip) ||
          /^[0-9a-fA-F:]+$/.test(ip);

        if (!valid) return send(res, 400, { message: 'IP tidak valid' });

        const endpoint = 'http://ip-api.com/json/' +
          encodeURIComponent(ip) +
          '?fields=status,message,country,countryCode,regionName,city,as,query';

        const response = await fetch(endpoint);
        const data = await response.json();

        if (!response.ok || data.status !== 'success')
          return send(res, 500, { message: data.message || 'IP tidak ditemukan' });

        const match = String(data.as || '').match(/^AS(\d+)/i);
        return send(res, 200, {
          ip: data.query,
          country: data.country,
          country_code: data.countryCode,
          state: data.regionName,
          city: data.city,
          asn: match ? match[1] : ''
        });
      }

      return send(res, 404, { message: 'API tidak ditemukan' });
    }

    const requested = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    const full = path.resolve(root, requested);

    if (!full.startsWith(root + path.sep))
      return send(res, 403, { message: 'Forbidden' });

    fs.readFile(full, (err, content) => {
      if (err) {
        res.writeHead(404);
        return res.end('File tidak ditemukan');
      }
      const ext = path.extname(full);
      const types = {
        '.html': 'text/html; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.svg': 'image/svg+xml'
      };
      res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream' });
      res.end(content);
    });
  } catch (error) {
    console.error(error);
    if (!res.headersSent) send(res, 500, { message: 'Terjadi kesalahan server' });
  }
});

server.listen(process.env.PORT || 8080, '0.0.0.0', () => {
  console.log('SHERAA PROXY berjalan di port ' + (process.env.PORT || 8080));
});
