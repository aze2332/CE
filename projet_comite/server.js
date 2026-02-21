'use strict';

// ============================================================
// COMITÉ D'ÉTHIQUE — SERVEUR BACKEND SÉCURISÉ
// ============================================================

const express    = require('express');
const session    = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const bcrypt     = require('bcryptjs');
const helmet     = require('helmet');
const path       = require('path');
const Database   = require('better-sqlite3');

const app  = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.SESSION_SECRET || 'CE_SECRET_CHANGE_MOI_EN_PROD_' + Math.random();

// ============================================================
// BASE DE DONNÉES SQLite
// ============================================================
const db = new Database(path.join(__dirname, 'comite.db'));

// Activer WAL pour de meilleures performances
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// Création des tables
db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    username  TEXT    NOT NULL UNIQUE,
    password  TEXT    NOT NULL,          -- bcrypt hash
    name      TEXT    NOT NULL,
    created_at TEXT   DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS plaintes (
    id          TEXT    PRIMARY KEY,
    date        TEXT    NOT NULL,
    anonymous   INTEGER NOT NULL DEFAULT 0,
    plaignant   TEXT,
    grade       TEXT,
    personne    TEXT    NOT NULL,
    categorie   TEXT    NOT NULL,
    gravite     TEXT    NOT NULL,
    date_faits  TEXT,
    description TEXT    NOT NULL,
    demandes    TEXT,
    status      TEXT    NOT NULL DEFAULT 'EN_ATTENTE',
    created_at  TEXT    DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS messages (
    id           TEXT PRIMARY KEY,
    date         TEXT NOT NULL,
    expediteur   TEXT,
    destinataire TEXT NOT NULL,
    nature       TEXT NOT NULL,
    sujet        TEXT NOT NULL,
    message      TEXT NOT NULL,
    urgent       INTEGER DEFAULT 0,
    status       TEXT NOT NULL DEFAULT 'NON_LU',
    created_at   TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS suggestions (
    id          TEXT PRIMARY KEY,
    date        TEXT NOT NULL,
    anonymous   INTEGER DEFAULT 0,
    auteur      TEXT,
    domaine     TEXT NOT NULL,
    titre       TEXT NOT NULL,
    description TEXT NOT NULL,
    priorite    TEXT NOT NULL DEFAULT 'NORMALE',
    status      TEXT NOT NULL DEFAULT 'NON_LU',
    created_at  TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS protocols (
    id        TEXT PRIMARY KEY,
    title     TEXT NOT NULL,
    category  TEXT NOT NULL,
    version   TEXT NOT NULL DEFAULT 'v1.0',
    date      TEXT NOT NULL,
    content   TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS site_content (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

// ============================================================
// DONNÉES PAR DÉFAUT
// ============================================================

// Compte admin par défaut (mot de passe: comite2026)
const adminExists = db.prepare('SELECT id FROM admins WHERE username = ?').get('admin');
if (!adminExists) {
  const hash = bcrypt.hashSync('comite2026', 12);
  db.prepare('INSERT INTO admins (username, password, name) VALUES (?, ?, ?)').run('admin', hash, 'Administrateur Principal');
  console.log('[INIT] Compte admin créé. Login: admin / MDP: comite2026');
  console.log('[AVERTISSEMENT] Changez ce mot de passe immédiatement en production !');
}

// Protocoles par défaut
const protoCount = db.prepare('SELECT COUNT(*) as n FROM protocols').get().n;
if (protoCount === 0) {
  const insertProto = db.prepare('INSERT OR IGNORE INTO protocols (id, title, category, version, date, content) VALUES (?, ?, ?, ?, ?, ?)');
  insertProto.run('CE-2026-01', 'Code de Conduite Général', 'ÉTHIQUE', 'v3.2', '2026-01-10',
    `PROTOCOLE CE-2026-01 — CODE DE CONDUITE GÉNÉRAL

ARTICLE 1 — PRINCIPES FONDAMENTAUX
Tout membre s'engage à respecter les principes d'intégrité, d'impartialité et de professionnalisme.

ARTICLE 2 — OBLIGATIONS
2.1 Respecter la hiérarchie et les procédures établies
2.2 Traiter toutes les parties avec équité
2.3 Signaler tout conflit d'intérêt potentiel
2.4 Maintenir la confidentialité des informations sensibles

ARTICLE 3 — SANCTIONS
Tout manquement est passible de sanctions disciplinaires pouvant aller jusqu'à l'exclusion.`);
  insertProto.run('CE-2026-02', 'Traitement des Plaintes', 'PROCÉDURE', 'v2.1', '2026-01-15',
    `PROTOCOLE CE-2026-02 — TRAITEMENT DES PLAINTES

ÉTAPE 1 : RÉCEPTION — Accusé de réception sous 48h ouvrées.
ÉTAPE 2 : INSTRUCTION — Rapporteur nommé. Délai d'instruction : 30 jours.
ÉTAPE 3 : DÉLIBÉRATION — Examen en séance plénière. Vote à la majorité simple.
ÉTAPE 4 : DÉCISION — Notification aux parties. Possibilité d'appel sous 15 jours.`);
  insertProto.run('CE-2026-03', 'Sécurité des Données', 'SÉCURITÉ', 'v1.5', '2026-01-20',
    `PROTOCOLE CE-2026-03 — SÉCURITÉ DES DONNÉES

CLASSIFICATION
- NIVEAU 0 : Public
- NIVEAU 1 : Usage interne
- NIVEAU 2 : Confidentiel
- NIVEAU 3 : Secret

Accès niveaux 2+ : habilitation explicite requise du Président.`);
  insertProto.run('CE-2026-04', "Protocole d'Urgence Éthique", 'URGENCE', 'v1.0', '2026-02-15',
    `PROTOCOLE CE-2026-04 — URGENCE ÉTHIQUE

Activation : Signalement immédiat au Président.
Convocation extraordinaire sous 24h.
Mesures conservatoires immédiates si nécessaire.
Rapport préliminaire sous 72h.`);
  insertProto.run('CE-2025-08', "Gestion des Conflits d'Intérêt", 'ÉTHIQUE', 'v2.0', '2025-11-03',
    `PROTOCOLE CE-2025-08 — CONFLITS D'INTÉRÊT

Tout membre doit déclarer tout conflit d'intérêt avant toute délibération concernée.
Le membre concerné se retire de la délibération.
Le Comité statue sur la suite à donner.`);
}

// Contenu site par défaut
const contentExists = db.prepare("SELECT key FROM site_content WHERE key = 'description'").get();
if (!contentExists) {
  db.prepare("INSERT INTO site_content (key, value) VALUES (?, ?)").run(
    'description',
    "Le Comité d'Éthique est l'instance indépendante chargée de veiller au respect des principes éthiques, déontologiques et réglementaires au sein de l'organisation. Fondé comme organe délibératif supérieur, il représente la conscience institutionnelle de la structure et garantit l'intégrité de toutes ses opérations.\n\nLe Comité exerce une autorité consultative et disciplinaire sur l'ensemble des membres, protocoles et décisions susceptibles d'affecter le cadre éthique de l'organisation."
  );
}

// ============================================================
// MIDDLEWARES
// ============================================================
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
    }
  }
}));

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false }));

// Sessions sécurisées stockées côté serveur
app.use(session({
  store: new SQLiteStore({ db: 'sessions.db', dir: __dirname }),
  secret: SECRET,
  name: 'ce_sid',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,      // Inaccessible au JavaScript client
    secure: false,       // Mettre true si HTTPS en production
    sameSite: 'strict',
    maxAge: 8 * 60 * 60 * 1000  // 8 heures
  }
}));

// Fichiers statiques (frontend)
app.use(express.static(path.join(__dirname, 'public')));

// ============================================================
// MIDDLEWARE D'AUTHENTIFICATION
// ============================================================
function requireAdmin(req, res, next) {
  if (req.session && req.session.admin) {
    return next();
  }
  return res.status(401).json({ error: 'Accès refusé — Authentification requise' });
}

// Limite les tentatives de login (anti brute-force simple)
const loginAttempts = {};
function rateLimitLogin(req, res, next) {
  const ip = req.ip;
  const now = Date.now();
  if (!loginAttempts[ip]) loginAttempts[ip] = [];
  loginAttempts[ip] = loginAttempts[ip].filter(t => now - t < 15 * 60 * 1000);
  if (loginAttempts[ip].length >= 10) {
    return res.status(429).json({ error: 'Trop de tentatives. Réessayez dans 15 minutes.' });
  }
  loginAttempts[ip].push(now);
  next();
}

// ============================================================
// GÉNÉRATEUR D'ID
// ============================================================
function generateId(prefix) {
  return prefix + '-' + Date.now().toString(36).toUpperCase().slice(-6) + Math.random().toString(36).slice(2, 5).toUpperCase();
}

// ============================================================
// ROUTES — AUTHENTIFICATION
// ============================================================

// POST /api/login
app.post('/api/login', rateLimitLogin, function(req, res) {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Identifiant et mot de passe requis' });
  }

  const admin = db.prepare('SELECT * FROM admins WHERE username = ?').get(username.trim());
  if (!admin) {
    // Délai fixe pour éviter le timing attack
    bcrypt.compareSync('dummy', '$2a$12$dummy_hash_to_prevent_timing');
    return res.status(401).json({ error: 'Identifiants incorrects' });
  }

  const valid = bcrypt.compareSync(password, admin.password);
  if (!valid) {
    return res.status(401).json({ error: 'Identifiants incorrects' });
  }

  // Régénérer la session pour éviter la fixation de session
  req.session.regenerate(function(err) {
    if (err) return res.status(500).json({ error: 'Erreur serveur' });
    req.session.admin = { id: admin.id, username: admin.username, name: admin.name };
    res.json({ success: true, name: admin.name });
  });
});

// POST /api/logout
app.post('/api/logout', function(req, res) {
  req.session.destroy(function() {
    res.clearCookie('ce_sid');
    res.json({ success: true });
  });
});

// GET /api/me — Vérifier la session active
app.get('/api/me', function(req, res) {
  if (req.session && req.session.admin) {
    res.json({ logged: true, name: req.session.admin.name });
  } else {
    res.json({ logged: false });
  }
});

// ============================================================
// ROUTES — PUBLIC
// ============================================================

// GET /api/stats
app.get('/api/stats', function(req, res) {
  res.json({
    plaintes:   db.prepare('SELECT COUNT(*) as n FROM plaintes').get().n,
    messages:   db.prepare('SELECT COUNT(*) as n FROM messages').get().n,
    suggestions:db.prepare('SELECT COUNT(*) as n FROM suggestions').get().n,
    protocols:  db.prepare('SELECT COUNT(*) as n FROM protocols').get().n
  });
});

// GET /api/protocols
app.get('/api/protocols', function(req, res) {
  const q = req.query.q || '';
  const cat = req.query.cat || '';
  let sql = 'SELECT * FROM protocols WHERE 1=1';
  const params = [];
  if (q) { sql += ' AND (title LIKE ? OR id LIKE ?)'; params.push('%'+q+'%', '%'+q+'%'); }
  if (cat) { sql += ' AND category = ?'; params.push(cat); }
  sql += ' ORDER BY date DESC';
  res.json(db.prepare(sql).all(...params));
});

// GET /api/content
app.get('/api/content', function(req, res) {
  const rows = db.prepare('SELECT * FROM site_content').all();
  const content = {};
  rows.forEach(function(r) { content[r.key] = r.value; });
  res.json(content);
});

// ============================================================
// ROUTES — SOUMISSIONS PUBLIQUES
// ============================================================

// POST /api/plaintes
app.post('/api/plaintes', function(req, res) {
  const d = req.body;
  if (!d.personne || !d.categorie || !d.gravite || !d.description) {
    return res.status(400).json({ error: 'Champs obligatoires manquants' });
  }
  if (d.description.length < 20) {
    return res.status(400).json({ error: 'Description trop courte (minimum 20 caractères)' });
  }
  const id = generateId('CE');
  db.prepare(`INSERT INTO plaintes (id, date, anonymous, plaignant, grade, personne, categorie, gravite, date_faits, description, demandes) 
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(id, new Date().toISOString(), d.anonymous ? 1 : 0, d.plaignant || 'ANONYME', d.grade || '',
         d.personne, d.categorie, d.gravite, d.date_faits || '', d.description, d.demandes || '');
  res.json({ success: true, id: id });
});

// POST /api/messages
app.post('/api/messages', function(req, res) {
  const d = req.body;
  if (!d.destinataire || !d.nature || !d.sujet || !d.message) {
    return res.status(400).json({ error: 'Champs obligatoires manquants' });
  }
  const id = generateId('MSG');
  db.prepare(`INSERT INTO messages (id, date, expediteur, destinataire, nature, sujet, message, urgent) 
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(id, new Date().toISOString(), d.expediteur || 'Anonyme', d.destinataire,
         d.nature, d.sujet, d.message, d.urgent ? 1 : 0);
  res.json({ success: true, id: id });
});

// POST /api/suggestions
app.post('/api/suggestions', function(req, res) {
  const d = req.body;
  if (!d.domaine || !d.titre || !d.description) {
    return res.status(400).json({ error: 'Champs obligatoires manquants' });
  }
  const id = generateId('SUG');
  db.prepare(`INSERT INTO suggestions (id, date, anonymous, auteur, domaine, titre, description, priorite) 
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(id, new Date().toISOString(), d.anonymous ? 1 : 0, d.auteur || 'Anonyme',
         d.domaine, d.titre, d.description, d.priorite || 'NORMALE');
  res.json({ success: true, id: id });
});

// ============================================================
// ROUTES — ADMIN SEULEMENT
// ============================================================

// GET /api/admin/plaintes
app.get('/api/admin/plaintes', requireAdmin, function(req, res) {
  res.json(db.prepare('SELECT * FROM plaintes ORDER BY created_at DESC').all());
});

// PATCH /api/admin/plaintes/:id
app.patch('/api/admin/plaintes/:id', requireAdmin, function(req, res) {
  const allowed = ['EN_ATTENTE', 'EN_COURS', 'RESOLU', 'CLASSE'];
  if (!allowed.includes(req.body.status)) return res.status(400).json({ error: 'Statut invalide' });
  db.prepare('UPDATE plaintes SET status = ? WHERE id = ?').run(req.body.status, req.params.id);
  res.json({ success: true });
});

// GET /api/admin/messages
app.get('/api/admin/messages', requireAdmin, function(req, res) {
  res.json(db.prepare('SELECT * FROM messages ORDER BY created_at DESC').all());
});

// PATCH /api/admin/messages/:id — Marquer comme lu
app.patch('/api/admin/messages/:id', requireAdmin, function(req, res) {
  db.prepare("UPDATE messages SET status = 'LU' WHERE id = ?").run(req.params.id);
  res.json({ success: true });
});

// GET /api/admin/suggestions
app.get('/api/admin/suggestions', requireAdmin, function(req, res) {
  res.json(db.prepare('SELECT * FROM suggestions ORDER BY created_at DESC').all());
});

// PATCH /api/admin/suggestions/:id
app.patch('/api/admin/suggestions/:id', requireAdmin, function(req, res) {
  db.prepare("UPDATE suggestions SET status = 'LU' WHERE id = ?").run(req.params.id);
  res.json({ success: true });
});

// POST /api/admin/protocols
app.post('/api/admin/protocols', requireAdmin, function(req, res) {
  const d = req.body;
  if (!d.id || !d.title || !d.category || !d.content) {
    return res.status(400).json({ error: 'Champs obligatoires manquants' });
  }
  db.prepare('INSERT OR REPLACE INTO protocols (id, title, category, version, date, content) VALUES (?, ?, ?, ?, ?, ?)')
    .run(d.id, d.title, d.category, d.version || 'v1.0', new Date().toISOString().slice(0, 10), d.content);
  res.json({ success: true });
});

// DELETE /api/admin/protocols/:id
app.delete('/api/admin/protocols/:id', requireAdmin, function(req, res) {
  db.prepare('DELETE FROM protocols WHERE id = ?').run(req.params.id);
  res.json({ success: true });
});

// PUT /api/admin/content
app.put('/api/admin/content', requireAdmin, function(req, res) {
  const { key, value } = req.body;
  if (!key || value === undefined) return res.status(400).json({ error: 'Données invalides' });
  db.prepare('INSERT OR REPLACE INTO site_content (key, value) VALUES (?, ?)').run(key, value);
  res.json({ success: true });
});

// GET /api/admin/accounts
app.get('/api/admin/accounts', requireAdmin, function(req, res) {
  const accounts = db.prepare('SELECT id, username, name, created_at FROM admins').all();
  res.json(accounts); // NE JAMAIS retourner les hashes !
});

// POST /api/admin/accounts
app.post('/api/admin/accounts', requireAdmin, function(req, res) {
  const { username, password, name } = req.body;
  if (!username || !password || password.length < 8) {
    return res.status(400).json({ error: 'Identifiant requis, mot de passe minimum 8 caractères' });
  }
  const exists = db.prepare('SELECT id FROM admins WHERE username = ?').get(username.trim());
  if (exists) return res.status(409).json({ error: 'Cet identifiant existe déjà' });
  const hash = bcrypt.hashSync(password, 12);
  db.prepare('INSERT INTO admins (username, password, name) VALUES (?, ?, ?)').run(username.trim(), hash, name || username);
  res.json({ success: true });
});

// DELETE /api/admin/accounts/:id
app.delete('/api/admin/accounts/:id', requireAdmin, function(req, res) {
  const id = parseInt(req.params.id);
  // Interdire la suppression du compte avec lequel on est connecté
  if (id === req.session.admin.id) {
    return res.status(403).json({ error: 'Impossible de supprimer votre propre compte' });
  }
  // Interdire de supprimer le dernier compte
  const count = db.prepare('SELECT COUNT(*) as n FROM admins').get().n;
  if (count <= 1) {
    return res.status(403).json({ error: 'Impossible de supprimer le dernier compte administrateur' });
  }
  db.prepare('DELETE FROM admins WHERE id = ?').run(id);
  res.json({ success: true });
});

// ============================================================
// DÉMARRAGE
// ============================================================
app.listen(PORT, function() {
  console.log('');
  console.log('╔══════════════════════════════════════════════╗');
  console.log('║  COMITÉ D\'ÉTHIQUE — SERVEUR SÉCURISÉ         ║');
  console.log('╠══════════════════════════════════════════════╣');
  console.log('║  URL  : http://localhost:' + PORT + '               ║');
  console.log('║  BD   : comite.db (SQLite)                   ║');
  console.log('╚══════════════════════════════════════════════╝');
  console.log('');
});
