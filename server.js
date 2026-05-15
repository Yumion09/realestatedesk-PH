const crypto = require('crypto');
const fsSync = require('fs');
const fs = require('fs/promises');
const http = require('http');
const path = require('path');

function loadEnvFile(){
  const envPath = path.join(__dirname, '.env');
  if(!fsSync.existsSync(envPath)) return;

  const lines = fsSync.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for(const line of lines){
    const trimmed = line.trim();
    if(!trimmed || trimmed.startsWith('#')) continue;

    const separator = trimmed.indexOf('=');
    if(separator === -1) continue;

    const key = trimmed.slice(0, separator).trim();
    let value = trimmed.slice(separator + 1).trim();
    if((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))){
      value = value.slice(1, -1);
    }

    if(key && process.env[key] === undefined){
      process.env[key] = value;
    }
  }
}

loadEnvFile();

const PORT = Number(process.env.PORT || 4173);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(ROOT, 'uploads');
const LISTINGS_FILE = path.join(DATA_DIR, 'listings.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SIGNINS_FILE = path.join(DATA_DIR, 'signins.csv');
const SIGNINS_XLS_FILE = path.join(DATA_DIR, 'signins.xls');
const sessions = new Map();
const userSessions = new Map();

const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.mp4': 'video/mp4'
};

async function ensureStorage(){
  await fs.mkdir(DATA_DIR, { recursive:true });
  await fs.mkdir(UPLOAD_DIR, { recursive:true });
  try{
    await fs.access(LISTINGS_FILE);
  } catch(error){
    await fs.writeFile(LISTINGS_FILE, '[]\n');
  }
  try{
    await fs.access(USERS_FILE);
  } catch(error){
    await fs.writeFile(USERS_FILE, '[]\n');
  }
  try{
    await fs.access(SIGNINS_FILE);
  } catch(error){
    await fs.writeFile(SIGNINS_FILE, 'Timestamp,Action,Name,Email,Phone,IP,User Agent\n');
  }
  try{
    await fs.access(SIGNINS_XLS_FILE);
  } catch(error){
    await writeSigninSpreadsheet([]);
  }
}

function sendJson(res, status, payload){
  res.writeHead(status, {
    'Content-Type':'application/json; charset=utf-8',
    'Cache-Control':'no-store'
  });
  res.end(JSON.stringify(payload));
}

function parseCookies(req){
  return Object.fromEntries((req.headers.cookie || '').split(';').filter(Boolean).map((part) => {
    const [key, ...value] = part.trim().split('=');
    return [key, decodeURIComponent(value.join('='))];
  }));
}

function isAuthenticated(req){
  const sid = parseCookies(req).cap_sid;
  const expires = sessions.get(sid);
  if(!sid || !expires || expires < Date.now()){
    sessions.delete(sid);
    return false;
  }
  sessions.set(sid, Date.now() + 1000 * 60 * 60 * 8);
  return true;
}

function isUserAuthenticated(req){
  const sid = parseCookies(req).cap_user_sid;
  const session = userSessions.get(sid);
  if(!sid || !session || session.expires < Date.now()){
    userSessions.delete(sid);
    return null;
  }
  session.expires = Date.now() + 1000 * 60 * 60 * 24 * 14;
  return session.user;
}

function readBody(req, maxBytes = 12 * 1024 * 1024){
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if(size > maxBytes){
        reject(new Error('Request body is too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJson(req){
  const body = await readBody(req);
  return body ? JSON.parse(body) : {};
}

async function readListings(){
  try{
    const data = await fs.readFile(LISTINGS_FILE, 'utf8');
    const listings = JSON.parse(data);
    return Array.isArray(listings) ? listings : [];
  } catch(error){
    return [];
  }
}

async function writeListings(listings){
  await fs.writeFile(LISTINGS_FILE, `${JSON.stringify(listings, null, 2)}\n`);
}

async function readUsers(){
  try{
    const data = await fs.readFile(USERS_FILE, 'utf8');
    const users = JSON.parse(data);
    return Array.isArray(users) ? users : [];
  } catch(error){
    return [];
  }
}

async function writeUsers(users){
  await fs.writeFile(USERS_FILE, `${JSON.stringify(users, null, 2)}\n`);
}

function cleanText(value, fallback = ''){
  return String(value || fallback).trim().slice(0, 2000);
}

function cleanEmail(value){
  return String(value || '').trim().toLowerCase().slice(0, 320);
}

function cleanPhone(value){
  return String(value || '').replace(/[^\d+()\-\s]/g, '').trim().slice(0, 80);
}

function cleanBoolean(value){
  return value === true || value === 'true' || value === 1 || value === '1';
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')){
  const hash = crypto.scryptSync(String(password || ''), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored){
  const [salt, expected] = String(stored || '').split(':');
  if(!salt || !expected) return false;
  const actual = crypto.scryptSync(String(password || ''), salt, 64);
  const expectedBuffer = Buffer.from(expected, 'hex');
  return expectedBuffer.length === actual.length && crypto.timingSafeEqual(actual, expectedBuffer);
}

function csvCell(value){
  return `"${String(value || '').replace(/"/g, '""')}"`;
}

function csvTextCell(value){
  const cleaned = String(value || '').replace(/"/g, '""');
  return `"=""${cleaned}"""`;
}

function htmlCell(value){
  return String(value || '').replace(/[&<>"']/g, (char) => ({
    '&':'&amp;',
    '<':'&lt;',
    '>':'&gt;',
    '"':'&quot;',
    "'":'&#39;'
  }[char]));
}

function spreadsheetTimestamp(){
  return new Date().toLocaleString('en-PH', {
    timeZone:'Asia/Manila',
    year:'numeric',
    month:'2-digit',
    day:'2-digit',
    hour:'2-digit',
    minute:'2-digit',
    second:'2-digit',
    hour12:false
  });
}

async function recordSignin(req, action, user){
  const timestamp = spreadsheetTimestamp();
  const record = {
    timestamp,
    action,
    name:user.name,
    email:user.email,
    phone:user.phone,
    ip:req.socket.remoteAddress || '',
    userAgent:req.headers['user-agent'] || ''
  };
  const row = [
    csvTextCell(record.timestamp),
    csvCell(record.action),
    csvCell(record.name),
    csvCell(record.email),
    csvTextCell(record.phone),
    csvCell(record.ip),
    csvCell(record.userAgent)
  ].join(',');
  await fs.appendFile(SIGNINS_FILE, `${row}\n`);
  await appendSigninSpreadsheet(record);
}

async function readSigninRecords(){
  try{
    const csv = await fs.readFile(SIGNINS_FILE, 'utf8');
    return csv.split(/\r?\n/).slice(1).filter(Boolean).map((line) => {
      const cells = [];
      let current = '';
      let quoted = false;
      for(let index = 0; index < line.length; index += 1){
        const char = line[index];
        if(char === '"' && line[index + 1] === '"'){
          current += '"';
          index += 1;
        } else if(char === '"'){
          quoted = !quoted;
        } else if(char === ',' && !quoted){
          cells.push(current);
          current = '';
        } else {
          current += char;
        }
      }
      cells.push(current);
      return {
        timestamp:cells[0]?.replace(/^="(.+)"$/, '$1') || '',
        action:cells[1] || '',
        name:cells[2] || '',
        email:cells[3] || '',
        phone:cells[4]?.replace(/^="(.+)"$/, '$1') || '',
        ip:cells[5] || '',
        userAgent:cells[6] || ''
      };
    });
  } catch(error){
    return [];
  }
}

async function writeSigninSpreadsheet(records){
  const rows = records.map((record) => `
    <tr>
      <td style="mso-number-format:'\\@';">${htmlCell(record.timestamp)}</td>
      <td>${htmlCell(record.action)}</td>
      <td>${htmlCell(record.name)}</td>
      <td>${htmlCell(record.email)}</td>
      <td style="mso-number-format:'\\@';">${htmlCell(record.phone)}</td>
      <td>${htmlCell(record.ip)}</td>
      <td>${htmlCell(record.userAgent)}</td>
    </tr>`).join('');
  const html = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <style>
    table{border-collapse:collapse;font-family:Arial,sans-serif;font-size:12px}
    th,td{border:1px solid #999;padding:6px;vertical-align:top}
    th{background:#1a1a1a;color:#fff}
  </style>
</head>
<body>
  <table>
    <thead>
      <tr><th>Timestamp</th><th>Action</th><th>Name</th><th>Email</th><th>Phone</th><th>IP</th><th>User Agent</th></tr>
    </thead>
    <tbody>${rows}</tbody>
  </table>
</body>
</html>`;
  await fs.writeFile(SIGNINS_XLS_FILE, html);
}

async function appendSigninSpreadsheet(record){
  const records = await readSigninRecords();
  records.push(record);
  await writeSigninSpreadsheet(records);
}

function publicUser(user){
  return {
    id:user.id,
    name:user.name,
    email:user.email,
    phone:user.phone,
    createdAt:user.createdAt,
    lastLoginAt:user.lastLoginAt
  };
}

function sendApiDocs(res){
  res.writeHead(200, {
    'Content-Type':'text/html; charset=utf-8',
    'Cache-Control':'no-store'
  });
  res.end(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>RealEstateDesk PH API</title>
  <style>
    body{margin:0;background:#101010;color:#f6f6f6;font:15px Arial,sans-serif;line-height:1.6;padding:32px}
    main{max-width:900px;margin:auto}
    h1{font-size:28px;margin:0 0 8px}
    p{color:#bdbdbd}
    code,pre{background:#1c1c1c;border:1px solid #333;border-radius:6px;color:#f5d27a}
    code{padding:2px 6px}
    pre{overflow:auto;padding:16px}
    a{color:#f5d27a}
    .route{border-top:1px solid #333;padding:18px 0}
  </style>
</head>
<body>
  <main>
    <h1>RealEstateDesk PH API</h1>
    <p>Server is running on port <code>${PORT}</code>. Use <a href="/api/health">/api/health</a> for a JSON status check.</p>
    <div class="route"><strong>POST /api/signup</strong><pre>{
  "name": "Client Name",
  "email": "client@example.com",
  "phone": "+639650318382",
  "password": "secret123"
}</pre></div>
    <div class="route"><strong>POST /api/signin</strong> or <strong>POST /api/user-login</strong><pre>{
  "email": "client@example.com",
  "password": "secret123"
}</pre></div>
    <div class="route"><strong>GET /api/user-session</strong><p>Checks the currently logged-in website user.</p></div>
    <div class="route"><strong>GET /api/listings</strong><p>Returns public property listings.</p></div>
    <div class="route"><strong>GET /api/signins.csv</strong><p>Admin-only CSV spreadsheet download after admin login.</p></div>
    <div class="route"><strong>GET /api/signins.xls</strong><p>Admin-only Excel-compatible spreadsheet download after admin login.</p></div>
  </main>
</body>
</html>`);
}

async function saveImage(dataUrl, id){
  const match = String(dataUrl || '').match(/^data:image\/(png|jpeg|jpg|webp|gif);base64,(.+)$/);
  if(!match){
    throw new Error('Please upload a PNG, JPG, WEBP, or GIF image.');
  }

  const extension = match[1] === 'jpeg' ? 'jpg' : match[1];
  const buffer = Buffer.from(match[2], 'base64');
  if(buffer.length > 8 * 1024 * 1024){
    throw new Error('Image must be smaller than 8 MB.');
  }

  const filename = `${id}.${extension}`;
  await fs.writeFile(path.join(UPLOAD_DIR, filename), buffer);
  return `/uploads/${filename}`;
}

async function serveStatic(req, res, pathname){
  if(pathname.startsWith('/data/')){
    res.writeHead(403, { 'Content-Type':'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }

  let decodedPathname = pathname;
  try{
    decodedPathname = decodeURIComponent(pathname);
  } catch(error){
    res.writeHead(400, { 'Content-Type':'text/plain; charset=utf-8' });
    res.end('Bad request');
    return;
  }

  const safePath = path.normalize(decodedPathname === '/' ? '/index.html' : decodedPathname).replace(/^(\.\.[/\\])+/, '');
  const filePath = path.join(ROOT, safePath);

  if(!filePath.startsWith(ROOT)){
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  try{
    const file = await fs.readFile(filePath);
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'Content-Type':mimeTypes[ext] || 'application/octet-stream'
    });
    res.end(file);
  } catch(error){
    res.writeHead(404, { 'Content-Type':'text/plain; charset=utf-8' });
    res.end('Not found');
  }
}

async function handleApi(req, res, pathname){
  if(req.method === 'GET' && pathname === '/api'){
    sendApiDocs(res);
    return;
  }

  if(req.method === 'GET' && pathname === '/api/health'){
    sendJson(res, 200, {
      ok:true,
      routes:[
        'POST /api/signup',
        'POST /api/signin',
        'POST /api/user-login',
        'GET /api/user-session',
        'GET /api/signins',
        'GET /api/signins.csv',
        'GET /api/signins.xls'
      ]
    });
    return;
  }

  if(req.method === 'GET' && pathname === '/api/session'){
    sendJson(res, 200, { authenticated:isAuthenticated(req) });
    return;
  }

  if(req.method === 'GET' && pathname === '/api/user-session'){
    sendJson(res, 200, { user:isUserAuthenticated(req) });
    return;
  }

  if(req.method === 'POST' && ['/api/signup', '/api/register'].includes(pathname)){
    const body = await readJson(req);
    const name = cleanText(body.name).slice(0, 120);
    const email = cleanEmail(body.email);
    const phone = cleanPhone(body.phone);
    const password = String(body.password || '');

    if(!name || !email || !phone || password.length < 6){
      sendJson(res, 400, { error:'Name, email, phone, and a 6+ character password are required.' });
      return;
    }

    const users = await readUsers();
    if(users.some((user) => user.email === email)){
      sendJson(res, 409, { error:'This email is already registered. Please log in instead.' });
      return;
    }

    const user = {
      id:Date.now(),
      name,
      email,
      phone,
      passwordHash:hashPassword(password),
      createdAt:new Date().toISOString(),
      lastLoginAt:new Date().toISOString()
    };
    users.push(user);
    await writeUsers(users);
    await recordSignin(req, 'signup', user);

    const sid = crypto.randomUUID();
    userSessions.set(sid, {
      user:publicUser(user),
      expires:Date.now() + 1000 * 60 * 60 * 24 * 14
    });
    res.writeHead(200, {
      'Content-Type':'application/json; charset=utf-8',
      'Set-Cookie':`cap_user_sid=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=1209600`,
      'Cache-Control':'no-store'
    });
    res.end(JSON.stringify({ user:publicUser(user) }));
    return;
  }

  if(req.method === 'POST' && ['/api/user-login', '/api/signin'].includes(pathname)){
    const body = await readJson(req);
    const email = cleanEmail(body.email);
    const password = String(body.password || '');
    const users = await readUsers();
    const user = users.find((item) => item.email === email);

    if(!user || !verifyPassword(password, user.passwordHash)){
      sendJson(res, 401, { error:'Incorrect email or password.' });
      return;
    }

    user.lastLoginAt = new Date().toISOString();
    await writeUsers(users);
    await recordSignin(req, 'login', user);

    const sid = crypto.randomUUID();
    userSessions.set(sid, {
      user:publicUser(user),
      expires:Date.now() + 1000 * 60 * 60 * 24 * 14
    });
    res.writeHead(200, {
      'Content-Type':'application/json; charset=utf-8',
      'Set-Cookie':`cap_user_sid=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=1209600`,
      'Cache-Control':'no-store'
    });
    res.end(JSON.stringify({ user:publicUser(user) }));
    return;
  }

  if(req.method === 'POST' && pathname === '/api/user-logout'){
    const sid = parseCookies(req).cap_user_sid;
    userSessions.delete(sid);
    res.writeHead(200, {
      'Content-Type':'application/json; charset=utf-8',
      'Set-Cookie':'cap_user_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0',
      'Cache-Control':'no-store'
    });
    res.end(JSON.stringify({ ok:true }));
    return;
  }

  if(req.method === 'GET' && pathname === '/api/signins'){
    if(!isAuthenticated(req)){
      sendJson(res, 401, { error:'Please log in again.' });
      return;
    }

    const users = await readUsers();
    sendJson(res, 200, users.map(publicUser).sort((a, b) => new Date(b.lastLoginAt || b.createdAt) - new Date(a.lastLoginAt || a.createdAt)));
    return;
  }

  if(req.method === 'GET' && pathname === '/api/signins.csv'){
    if(!isAuthenticated(req)){
      sendJson(res, 401, { error:'Please log in again.' });
      return;
    }

    const csv = await fs.readFile(SIGNINS_FILE, 'utf8').catch(() => 'Timestamp,Action,Name,Email,Phone,IP,User Agent\n');
    res.writeHead(200, {
      'Content-Type':'text/csv; charset=utf-8',
      'Content-Disposition':'attachment; filename="website-signins.csv"',
      'Cache-Control':'no-store'
    });
    res.end(csv);
    return;
  }

  if(req.method === 'GET' && pathname === '/api/signins.xls'){
    if(!isAuthenticated(req)){
      sendJson(res, 401, { error:'Please log in again.' });
      return;
    }

    await writeSigninSpreadsheet(await readSigninRecords());
    const spreadsheet = await fs.readFile(SIGNINS_XLS_FILE, 'utf8').catch(() => '');
    res.writeHead(200, {
      'Content-Type':'application/vnd.ms-excel; charset=utf-8',
      'Content-Disposition':'attachment; filename="website-signins.xls"',
      'Cache-Control':'no-store'
    });
    res.end(spreadsheet);
    return;
  }

  if(req.method === 'POST' && pathname === '/api/login'){
    const body = await readJson(req);
    if(body.password !== ADMIN_PASSWORD){
      sendJson(res, 401, { error:'Incorrect password.' });
      return;
    }

    const sid = crypto.randomUUID();
    sessions.set(sid, Date.now() + 1000 * 60 * 60 * 8);
    res.writeHead(200, {
      'Content-Type':'application/json; charset=utf-8',
      'Set-Cookie':`cap_sid=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800`,
      'Cache-Control':'no-store'
    });
    res.end(JSON.stringify({ ok:true }));
    return;
  }

  if(req.method === 'POST' && pathname === '/api/logout'){
    const sid = parseCookies(req).cap_sid;
    sessions.delete(sid);
    res.writeHead(200, {
      'Content-Type':'application/json; charset=utf-8',
      'Set-Cookie':'cap_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0',
      'Cache-Control':'no-store'
    });
    res.end(JSON.stringify({ ok:true }));
    return;
  }

  if(req.method === 'GET' && pathname === '/api/listings'){
    sendJson(res, 200, await readListings());
    return;
  }

  if(req.method === 'POST' && pathname === '/api/listings'){
    if(!isAuthenticated(req)){
      sendJson(res, 401, { error:'Please log in again.' });
      return;
    }

    const body = await readJson(req);
    const id = Date.now();
    const image = await saveImage(body.image, id);
    const listing = {
      id,
      title:cleanText(body.title),
      type:cleanText(body.type, 'Commercial Property'),
      location:cleanText(body.location),
      price:cleanText(body.price, 'Contact for pricing'),
      area:cleanText(body.area),
      zoning:cleanText(body.zoning),
      description:cleanText(body.description),
      image,
      forSale:cleanBoolean(body.forSale) || cleanBoolean(body.prioritySale),
      prioritySale:cleanBoolean(body.prioritySale),
      createdAt:new Date().toISOString()
    };

    if(!listing.title || !listing.location || !listing.description){
      sendJson(res, 400, { error:'Title, location, and description are required.' });
      return;
    }

    const listings = await readListings();
    listings.push(listing);
    await writeListings(listings);
    sendJson(res, 201, listing);
    return;
  }

  const deleteMatch = pathname.match(/^\/api\/listings\/(\d+)$/);
  if(req.method === 'PATCH' && deleteMatch){
    if(!isAuthenticated(req)){
      sendJson(res, 401, { error:'Please log in again.' });
      return;
    }

    const id = Number(deleteMatch[1]);
    const body = await readJson(req);
    const nextType = cleanText(body.type, 'Commercial Lots');

    if(!['Commercial Lots', 'Commercial Spaces'].includes(nextType)){
      sendJson(res, 400, { error:'Type must be Commercial Lots or Commercial Spaces.' });
      return;
    }

    const listings = await readListings();
    const listing = listings.find((item) => item.id === id);
    if(!listing){
      sendJson(res, 404, { error:'Listing not found.' });
      return;
    }

    const previousImage = listing.image;
    let nextImage = previousImage;
    if(body.image && String(body.image).startsWith('data:image/')){
      nextImage = await saveImage(body.image, id);
    }

    const nextListing = {
      ...listing,
      title:cleanText(body.title, listing.title),
      type:nextType,
      location:cleanText(body.location, listing.location),
      price:cleanText(body.price, listing.price || 'Contact for pricing'),
      area:cleanText(body.area, listing.area),
      zoning:cleanText(body.zoning, listing.zoning),
      description:cleanText(body.description, listing.description),
      image:nextImage,
      forSale:cleanBoolean(body.forSale) || cleanBoolean(body.prioritySale),
      prioritySale:cleanBoolean(body.prioritySale),
      updatedAt:new Date().toISOString()
    };

    if(!nextListing.title || !nextListing.location || !nextListing.description){
      sendJson(res, 400, { error:'Title, location, and description are required.' });
      return;
    }

    Object.assign(listing, nextListing);
    await writeListings(listings);

    if(body.image && String(body.image).startsWith('data:image/') && previousImage && previousImage.startsWith('/uploads/') && previousImage !== nextImage){
      await fs.unlink(path.join(ROOT, previousImage)).catch(() => {});
    }

    sendJson(res, 200, listing);
    return;
  }

  if(req.method === 'DELETE' && deleteMatch){
    if(!isAuthenticated(req)){
      sendJson(res, 401, { error:'Please log in again.' });
      return;
    }

    const id = Number(deleteMatch[1]);
    const listings = await readListings();
    const listing = listings.find((item) => item.id === id);
    await writeListings(listings.filter((item) => item.id !== id));

    if(listing && listing.image && listing.image.startsWith('/uploads/')){
      await fs.unlink(path.join(ROOT, listing.image)).catch(() => {});
    }

    sendJson(res, 200, { ok:true });
    return;
  }

  sendJson(res, 404, { error:'API route not found.' });
}

async function main(){
  await ensureStorage();

  const server = http.createServer(async (req, res) => {
    try{
      const url = new URL(req.url, `http://${req.headers.host}`);
      if(url.pathname === '/api' || url.pathname.startsWith('/api/')){
        await handleApi(req, res, url.pathname);
        return;
      }
      await serveStatic(req, res, url.pathname);
    } catch(error){
      sendJson(res, 500, { error:error.message || 'Server error.' });
    }
  });

  server.listen(PORT, () => {
    console.log(`RealEstateDesk PH running at http://localhost:${PORT}`);
    console.log(`Admin password: ${ADMIN_PASSWORD}`);
  });
}

main();
