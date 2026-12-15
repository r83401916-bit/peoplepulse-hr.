require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, 'peoplepulse.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL COLLATE NOCASE UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('admin','hr')),
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS employees (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 employee_code TEXT NOT NULL UNIQUE,
 first_name TEXT NOT NULL,
 last_name TEXT NOT NULL,
 email TEXT NOT NULL COLLATE NOCASE UNIQUE,
 phone TEXT,
 department TEXT,
 designation TEXT,
 employment_type TEXT,
 joining_date TEXT,
 status TEXT NOT NULL DEFAULT 'Active',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS departments (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL COLLATE NOCASE UNIQUE,
 description TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS attendance (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
 attendance_date TEXT NOT NULL,
 check_in TEXT,
 check_out TEXT,
 status TEXT NOT NULL,
 UNIQUE(employee_id, attendance_date)
);
CREATE TABLE IF NOT EXISTS leave_requests (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
 leave_type TEXT NOT NULL,
 start_date TEXT NOT NULL,
 end_date TEXT NOT NULL,
 reason TEXT,
 status TEXT NOT NULL DEFAULT 'Pending',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS recruitment (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 position TEXT NOT NULL,
 department TEXT,
 candidate_name TEXT NOT NULL,
 candidate_email TEXT,
 stage TEXT NOT NULL DEFAULT 'Applied',
 applied_on TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS performance_reviews (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
 review_period TEXT NOT NULL,
 rating REAL,
 comments TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS announcements (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT NOT NULL,
 body TEXT NOT NULL,
 created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS support_tickets (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 subject TEXT NOT NULL,
 message TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Open',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: DATA_DIR }),
  secret: process.env.SESSION_SECRET || 'local-development-secret-change-before-sharing',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: 8 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, 'public')));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many attempts. Please try again later.' } });
const emailOk = v => typeof v === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.trim());
const text = v => typeof v === 'string' ? v.trim() : '';
const currentUser = req => req.session.user || null;
function auth(req, res, next) {
  if (!currentUser(req)) return res.status(401).json({ error: 'Please sign in.' });
  const user = db.prepare('SELECT id,name,email,role,active FROM users WHERE id=?').get(req.session.user.id);
  if (!user || !user.active) { req.session.destroy(() => {}); return res.status(401).json({ error: 'Account unavailable. Please sign in again.' }); }
  req.user = user; next();
}
function admin(req, res, next) { if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin permission required.' }); next(); }
function asyncRoute(fn) { return (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next); }

app.get('/api/setup-status', (req,res) => res.json({ needsSetup: db.prepare('SELECT COUNT(*) n FROM users').get().n === 0 }));
app.post('/api/setup', loginLimiter, asyncRoute(async (req,res) => {
  if (db.prepare('SELECT COUNT(*) n FROM users').get().n !== 0) return res.status(409).json({ error: 'Initial setup has already been completed.' });
  const name=text(req.body.name), email=text(req.body.email).toLowerCase(), password=String(req.body.password || '');
  if (!name || !emailOk(email) || password.length < 10) return res.status(400).json({ error: 'Enter a name, valid email, and password with at least 10 characters.' });
  const hash=await bcrypt.hash(password,12);
  try {
    const result=db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')").run(name,email,hash);
    req.session.user={id:Number(result.lastInsertRowid)};
    res.json({ ok:true });
  } catch(e) { res.status(409).json({ error:'That email address is already registered.' }); }
}));
// One-time administrator recovery. Configure ADMIN_RECOVERY_KEY in the hosting dashboard,
// open /recover.html, and use the same key there. A key can only be used once per database.
const recoveryLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many recovery attempts. Please wait 15 minutes.' } });
db.exec(`CREATE TABLE IF NOT EXISTS used_admin_recovery_keys (key_hash TEXT PRIMARY KEY, used_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`);
app.post('/api/admin/recover-password', recoveryLimiter, asyncRoute(async (req,res) => {
  const configuredKey = String(process.env.ADMIN_RECOVERY_KEY || '');
  const suppliedKey = String(req.body.recoveryKey || '');
  const email = text(req.body.email).toLowerCase();
  const newPassword = String(req.body.newPassword || '');
  if (!configuredKey || configuredKey.length < 24) return res.status(503).json({ error: 'Admin recovery is not enabled. Add ADMIN_RECOVERY_KEY in the hosting environment first.' });
  const expected = Buffer.from(configuredKey);
  const supplied = Buffer.from(suppliedKey);
  if (expected.length !== supplied.length || !crypto.timingSafeEqual(expected, supplied)) return res.status(401).json({ error: 'Recovery key is incorrect.' });
  if (!emailOk(email)) return res.status(400).json({ error: 'Enter the administrator email address.' });
  if (newPassword.length < 12) return res.status(400).json({ error: 'New password must contain at least 12 characters.' });
  const keyHash = crypto.createHash('sha256').update(configuredKey).digest('hex');
  if (db.prepare('SELECT 1 FROM used_admin_recovery_keys WHERE key_hash=?').get(keyHash)) return res.status(409).json({ error: 'This recovery key has already been used. Generate a new ADMIN_RECOVERY_KEY in the hosting dashboard.' });
  const adminUser = db.prepare("SELECT id FROM users WHERE email=? AND role='admin' AND active=1").get(email);
  if (!adminUser) return res.status(404).json({ error: 'No active administrator account was found for that email.' });
  const hash = await bcrypt.hash(newPassword, 12);
  const reset = db.transaction(() => {
    db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash, adminUser.id);
    db.prepare('INSERT INTO used_admin_recovery_keys(key_hash) VALUES(?)').run(keyHash);
  });
  reset();
  res.json({ ok: true, message: 'Administrator password reset successfully. You can now sign in.' });
}));

app.post('/api/login', loginLimiter, asyncRoute(async (req,res) => {
  const email=text(req.body.email).toLowerCase(), password=String(req.body.password || '');
  const user=db.prepare('SELECT * FROM users WHERE email=? AND active=1').get(email);
  if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({ error:'Email or password is incorrect.' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error:'Unable to start session.' });
    req.session.user={id:user.id};
    res.json({ ok:true });
  });
}));
app.post('/api/logout', (req,res) => req.session.destroy(() => res.json({ ok:true })));
app.get('/api/me', auth, (req,res) => res.json({ user:req.user }));
app.post('/api/change-password', auth, asyncRoute(async (req,res) => {
  const old=String(req.body.currentPassword||''), next=String(req.body.newPassword||'');
  const row=db.prepare('SELECT password_hash FROM users WHERE id=?').get(req.user.id);
  if (!(await bcrypt.compare(old,row.password_hash))) return res.status(400).json({error:'Current password is incorrect.'});
  if (next.length < 10) return res.status(400).json({error:'New password must contain at least 10 characters.'});
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(await bcrypt.hash(next,12),req.user.id);
  res.json({ok:true});
}));

// Admin-only HR account management. HR accounts are created by the administrator; public registration is disabled.
app.get('/api/users', auth, admin, (req,res) => res.json(db.prepare('SELECT id,name,email,role,active,created_at FROM users ORDER BY created_at DESC').all()));
app.post('/api/users', auth, admin, asyncRoute(async (req,res) => {
  const name=text(req.body.name), email=text(req.body.email).toLowerCase(), password=String(req.body.password||'');
  if (!name || !emailOk(email) || password.length < 10) return res.status(400).json({error:'Enter a name, valid email, and temporary password of at least 10 characters.'});
  try { const r=db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'hr')").run(name,email,await bcrypt.hash(password,12)); res.status(201).json({id:r.lastInsertRowid}); }
  catch(e) { res.status(409).json({error:'An account with that email already exists.'}); }
}));
app.patch('/api/users/:id/status', auth, admin, (req,res) => {
  const id=Number(req.params.id), active=req.body.active ? 1 : 0;
  if (id===req.user.id && !active) return res.status(400).json({error:'You cannot deactivate your own account.'});
  const r=db.prepare('UPDATE users SET active=? WHERE id=? AND role=\'hr\'').run(active,id);
  if (!r.changes) return res.status(404).json({error:'HR account not found.'}); res.json({ok:true});
});
app.delete('/api/users/:id', auth, admin, (req,res) => {
  const id=Number(req.params.id); if(id===req.user.id) return res.status(400).json({error:'You cannot delete your own account.'});
  const r=db.prepare("DELETE FROM users WHERE id=? AND role='hr'").run(id); if(!r.changes) return res.status(404).json({error:'HR account not found.'}); res.json({ok:true});
});

const modules = {
 employees: { table:'employees', fields:['employee_code','first_name','last_name','email','phone','department','designation','employment_type','joining_date','status'], required:['employee_code','first_name','last_name','email'] },
 departments: { table:'departments', fields:['name','description'], required:['name'] },
 recruitment: { table:'recruitment', fields:['position','department','candidate_name','candidate_email','stage','applied_on'], required:['position','candidate_name'] },
 announcements: { table:'announcements', fields:['title','body'], required:['title','body'] }
};
for (const [key, config] of Object.entries(modules)) {
  app.get(`/api/${key}`, auth, (req,res) => {
    const rows = key==='announcements' ? db.prepare('SELECT a.*,u.name AS author FROM announcements a LEFT JOIN users u ON u.id=a.created_by ORDER BY a.created_at DESC').all() : db.prepare(`SELECT * FROM ${config.table} ORDER BY id DESC`).all();
    res.json(rows);
  });
  app.post(`/api/${key}`, auth, (req,res) => {
    const data={}; for(const f of config.fields) data[f]=text(req.body[f]);
    if(config.required.some(f=>!data[f])) return res.status(400).json({error:'Please complete all required fields.'});
    if(key==='employees' && !emailOk(data.email)) return res.status(400).json({error:'Enter a valid employee email.'});
    if(key==='announcements') { const r=db.prepare('INSERT INTO announcements(title,body,created_by) VALUES(?,?,?)').run(data.title,data.body,req.user.id); return res.status(201).json({id:r.lastInsertRowid}); }
    const cols=config.fields.join(','), marks=config.fields.map(()=>'?').join(',');
    try { const r=db.prepare(`INSERT INTO ${config.table}(${cols}) VALUES(${marks})`).run(...config.fields.map(f=>data[f]||null)); res.status(201).json({id:r.lastInsertRowid}); }
    catch(e) { if(String(e.message).includes('UNIQUE')) return res.status(409).json({error:'A record with that unique value already exists.'}); throw e; }
  });
  app.delete(`/api/${key}/:id`, auth, (req,res) => { const r=db.prepare(`DELETE FROM ${config.table} WHERE id=?`).run(Number(req.params.id)); if(!r.changes) return res.status(404).json({error:'Record not found.'}); res.json({ok:true}); });
}
app.get('/api/attendance', auth, (req,res)=>res.json(db.prepare('SELECT a.*,e.first_name||\' \'||e.last_name AS employee_name,e.employee_code FROM attendance a JOIN employees e ON e.id=a.employee_id ORDER BY attendance_date DESC').all()));
app.post('/api/attendance', auth, (req,res)=>{
 const employeeId=Number(req.body.employee_id), date=text(req.body.attendance_date), status=text(req.body.status), checkIn=text(req.body.check_in), checkOut=text(req.body.check_out);
 if(!employeeId||!date||!['Present','Absent','Half Day','Work From Home'].includes(status)) return res.status(400).json({error:'Complete the required attendance fields.'});
 try { const r=db.prepare('INSERT INTO attendance(employee_id,attendance_date,check_in,check_out,status) VALUES(?,?,?,?,?)').run(employeeId,date,checkIn||null,checkOut||null,status); res.status(201).json({id:r.lastInsertRowid}); } catch(e){res.status(409).json({error:'Attendance already exists for this employee and date.'});}
});
app.delete('/api/attendance/:id',auth,(req,res)=>{const r=db.prepare('DELETE FROM attendance WHERE id=?').run(Number(req.params.id));if(!r.changes)return res.status(404).json({error:'Record not found.'});res.json({ok:true});});
app.get('/api/leaves',auth,(req,res)=>res.json(db.prepare('SELECT l.*,e.first_name||\' \'||e.last_name AS employee_name,e.employee_code FROM leave_requests l JOIN employees e ON e.id=l.employee_id ORDER BY l.created_at DESC').all()));
app.post('/api/leaves',auth,(req,res)=>{const d=req.body; if(!Number(d.employee_id)||!text(d.leave_type)||!text(d.start_date)||!text(d.end_date))return res.status(400).json({error:'Complete all required fields.'});const r=db.prepare('INSERT INTO leave_requests(employee_id,leave_type,start_date,end_date,reason) VALUES(?,?,?,?,?)').run(Number(d.employee_id),text(d.leave_type),text(d.start_date),text(d.end_date),text(d.reason)||null);res.status(201).json({id:r.lastInsertRowid});});
app.patch('/api/leaves/:id/status',auth,(req,res)=>{const status=text(req.body.status);if(!['Approved','Rejected','Pending'].includes(status))return res.status(400).json({error:'Invalid leave status.'});const r=db.prepare('UPDATE leave_requests SET status=? WHERE id=?').run(status,Number(req.params.id));if(!r.changes)return res.status(404).json({error:'Request not found.'});res.json({ok:true});});
app.get('/api/performance',auth,(req,res)=>res.json(db.prepare('SELECT p.*,e.first_name||\' \'||e.last_name AS employee_name,e.employee_code FROM performance_reviews p JOIN employees e ON e.id=p.employee_id ORDER BY p.created_at DESC').all()));
app.post('/api/performance',auth,(req,res)=>{const d=req.body;if(!Number(d.employee_id)||!text(d.review_period))return res.status(400).json({error:'Select an employee and review period.'});const rating=d.rating===''||d.rating==null?null:Number(d.rating);if(rating!==null&&(rating<1||rating>5))return res.status(400).json({error:'Rating must be between 1 and 5.'});const r=db.prepare('INSERT INTO performance_reviews(employee_id,review_period,rating,comments) VALUES(?,?,?,?)').run(Number(d.employee_id),text(d.review_period),rating,text(d.comments)||null);res.status(201).json({id:r.lastInsertRowid});});

// In-app assistant. Add OPENAI_API_KEY in .env to enable AI responses; without it a helpful local guide remains available.
app.post('/api/assistant', auth, asyncRoute(async (req,res) => {
  const message=text(req.body.message);
  if (!message || message.length > 1200) return res.status(400).json({error:'Enter a message under 1,200 characters.'});
  const key=process.env.OPENAI_API_KEY;
  if (key) {
    const response=await fetch('https://api.openai.com/v1/responses',{
      method:'POST',headers:{'Authorization':`Bearer ${key}`,'Content-Type':'application/json'},
      body:JSON.stringify({model:process.env.OPENAI_MODEL||'gpt-4.1-mini',instructions:'You are PeoplePulse Assistant, the in-app support guide for PeoplePulse HR. Help users troubleshoot the app and explain its HR modules. Be concise, practical and friendly. Never claim to access or change private HR records. For account, data-loss, permissions, or security incidents, advise the user to submit a support ticket. The application uses a local SQLite database. The first administrator creates HR accounts; public registration is disabled. Do not invent features.',input:message,max_output_tokens:350})
    });
    const payload=await response.json();
    if(!response.ok) return res.status(502).json({error:'The AI assistant is temporarily unavailable. Please submit a support ticket.'});
    const reply=payload.output?.flatMap(x=>x.content||[]).filter(x=>x.type==='output_text').map(x=>x.text).join('\n')||'I could not prepare a response. Please try again.';
    return res.json({reply,mode:'ai'});
  }
  const q=message.toLowerCase(); let reply='I can help with navigation, account access and common HR workflows. Tell me what you were trying to do and what happened. If the issue continues, use “Contact support” to create a ticket.';
  if(q.includes('employee')) reply='To add an employee, open Employees from the left navigation and choose “Add employee”. Complete the required employee ID, name and work email fields, then save. The directory starts empty until you add real records.';
  else if(q.includes('login')||q.includes('password')||q.includes('sign in')) reply='Check that you are using the email linked to your account. The administrator creates HR accounts and provides the initial password. If you are already signed in, open Settings & appearance to change your password. An administrator can reactivate a disabled HR account.';
  else if(q.includes('account')||q.includes('hr user')) reply='Only the administrator can open HR Accounts and create additional HR users. Choose “Add HR account”, enter the person’s name, work email and a temporary password, then share the credentials securely.';
  else if(q.includes('theme')||q.includes('colour')||q.includes('color')) reply='Use the colour selector in the top bar for a quick theme change, or open Settings & appearance to choose Indigo, Ocean, Emerald, Violet, Rose or Midnight. Your choice is saved in this browser.';
  else if(q.includes('attendance')||q.includes('leave')||q.includes('performance')) reply='Attendance, Leave Management and Performance are linked to your employee directory. Add employees first, then create the relevant records from each section. No sample records are preloaded.';
  else if(q.includes('mobile')||q.includes('phone')||q.includes('responsive')) reply='PeoplePulse adapts to desktop, tablet and mobile screens. On mobile, tap the menu icon in the top bar to open navigation. Tables can be scrolled horizontally when needed.';
  else if(q.includes('data')||q.includes('database')||q.includes('backup')) reply='Application records are stored in the SQLite database under the project’s data folder. Keep that folder safe and include it in your backup routine. Do not delete the database while the app is running.';
  return res.json({reply,mode:'local-help'});
}));
app.post('/api/support-tickets', auth, (req,res) => {
  const subject=text(req.body.subject), message=text(req.body.message);
  if(!subject||!message) return res.status(400).json({error:'Add a subject and describe the issue.'});
  const r=db.prepare('INSERT INTO support_tickets(user_id,subject,message) VALUES(?,?,?)').run(req.user.id,subject,message);
  res.status(201).json({id:r.lastInsertRowid,ok:true});
});
app.get('/api/support-tickets', auth, admin, (req,res)=>res.json(db.prepare('SELECT t.*,u.name AS requester,u.email FROM support_tickets t LEFT JOIN users u ON u.id=t.user_id ORDER BY t.created_at DESC').all()));
app.patch('/api/support-tickets/:id/status', auth, admin, (req,res)=>{
  const status=text(req.body.status); if(!['Open','In progress','Resolved'].includes(status))return res.status(400).json({error:'Invalid ticket status.'});
  const r=db.prepare('UPDATE support_tickets SET status=? WHERE id=?').run(status,Number(req.params.id)); if(!r.changes)return res.status(404).json({error:'Ticket not found.'}); res.json({ok:true});
});

app.get('/api/dashboard',auth,(req,res)=>{
 const count=t=>db.prepare(`SELECT COUNT(*) n FROM ${t}`).get().n;
 res.json({employees:count('employees'),departments:count('departments'),attendance:count('attendance'),pendingLeaves:db.prepare("SELECT COUNT(*) n FROM leave_requests WHERE status='Pending'").get().n,openRoles:db.prepare("SELECT COUNT(*) n FROM recruitment WHERE stage NOT IN ('Hired','Closed')").get().n,reviews:count('performance_reviews'),announcements:count('announcements')});
});
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:'Something went wrong. Please try again.'});});
app.listen(PORT,'0.0.0.0',()=>console.log(`PeoplePulse HR running at http://127.0.0.1:${PORT} (LAN access enabled)`));
