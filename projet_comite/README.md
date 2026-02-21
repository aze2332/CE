# COMITÉ D'ÉTHIQUE — SYSTÈME INTRANET SÉCURISÉ

## Architecture

```
projet_comite/
├── server.js          ← Serveur Express.js (backend)
├── package.json       ← Dépendances Node.js
├── comite.db          ← Base de données SQLite (créée au démarrage)
├── sessions.db        ← Sessions sécurisées (créé au démarrage)
├── public/
│   └── index.html     ← Interface utilisateur (frontend)
└── README.md
```

## Stack technique

| Composant      | Technologie           | Rôle                                      |
|----------------|-----------------------|-------------------------------------------|
| Serveur        | Node.js + Express     | API REST, gestion des sessions            |
| Base de données| SQLite (better-sqlite3)| Stockage persistant des données          |
| Authentification| bcryptjs + express-session | Hachage bcrypt (coût 12) + sessions HTTP |
| Sécurité HTTP  | Helmet.js             | En-têtes CSP, X-Frame, etc.              |
| Frontend       | HTML/CSS/JS vanilla   | Pas de framework, 100% compatible         |

## Installation & Démarrage

### Prérequis
- Node.js >= 16.x  →  https://nodejs.org
- npm (inclus avec Node.js)

### 1. Installer les dépendances
```bash
cd projet_comite
npm install
```

### 2. Démarrer le serveur
```bash
node server.js
```

### 3. Ouvrir dans le navigateur
```
http://localhost:3000
```

## Identifiants par défaut

| Rôle         | Identifiant | Mot de passe  |
|--------------|-------------|---------------|
| Administrateur | `admin`   | `comite2026`  |

> ⚠️ **CHANGEZ CE MOT DE PASSE immédiatement** via le panneau admin > Comptes.

## Sécurité implémentée

### Mots de passe
- Hachage **bcrypt** avec coût 12 (≈300ms/hash — résistant aux attaques brute-force)
- Le mot de passe en clair n'est **jamais** stocké ni transmis après connexion
- Impossible de retrouver un mot de passe depuis la base de données

### Sessions
- Sessions stockées **côté serveur** dans SQLite (jamais dans le navigateur)
- Cookie `HttpOnly` → inaccessible au JavaScript côté client
- Cookie `SameSite=Strict` → protection CSRF
- Régénération de session à chaque connexion (protection contre la fixation de session)
- Expiration automatique après 8 heures

### Anti brute-force
- Maximum 10 tentatives de connexion par IP par 15 minutes
- Délai constant en cas d'identifiant inconnu (protection timing attack)

### En-têtes HTTP (Helmet.js)
- Content-Security-Policy
- X-Frame-Options (clickjacking)
- X-Content-Type-Options
- Referrer-Policy

### API
- Toutes les routes `/api/admin/*` nécessitent une session active
- Impossible de supprimer son propre compte ou le dernier compte admin
- Validation côté serveur de tous les champs

## Mise en production (recommandations)

### 1. HTTPS obligatoire
```nginx
server {
    listen 443 ssl;
    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;
    location / { proxy_pass http://localhost:3000; }
}
```

### 2. Activer le cookie sécurisé
Dans `server.js`, modifier :
```js
cookie: {
  secure: true,  // ← Mettre true en HTTPS
  ...
}
```

### 3. Variable d'environnement pour le secret de session
```bash
SESSION_SECRET="votre_secret_tres_long_aleatoire" node server.js
```

### 4. Sauvegarde de la base de données
```bash
# Cron quotidien
0 2 * * * cp /path/to/comite.db /backups/comite_$(date +%Y%m%d).db
```

## API Reference (résumé)

| Méthode | Route                        | Accès  | Description                    |
|---------|------------------------------|--------|--------------------------------|
| POST    | /api/login                   | Public | Connexion admin                |
| POST    | /api/logout                  | Admin  | Déconnexion                    |
| GET     | /api/me                      | Public | Vérifier session               |
| GET     | /api/stats                   | Public | Compteurs                      |
| GET     | /api/protocols               | Public | Liste des protocoles           |
| GET     | /api/content                 | Public | Contenu du site                |
| POST    | /api/plaintes                | Public | Déposer une plainte            |
| POST    | /api/messages                | Public | Envoyer un message             |
| POST    | /api/suggestions             | Public | Envoyer une suggestion         |
| GET     | /api/admin/plaintes          | Admin  | Toutes les plaintes            |
| PATCH   | /api/admin/plaintes/:id      | Admin  | Mettre à jour statut           |
| GET     | /api/admin/messages          | Admin  | Tous les messages              |
| GET     | /api/admin/suggestions       | Admin  | Toutes les suggestions         |
| POST    | /api/admin/protocols         | Admin  | Ajouter un protocole           |
| DELETE  | /api/admin/protocols/:id     | Admin  | Supprimer un protocole         |
| PUT     | /api/admin/content           | Admin  | Modifier le contenu            |
| GET     | /api/admin/accounts          | Admin  | Liste des comptes admin        |
| POST    | /api/admin/accounts          | Admin  | Créer un compte admin          |
| DELETE  | /api/admin/accounts/:id      | Admin  | Supprimer un compte admin      |
