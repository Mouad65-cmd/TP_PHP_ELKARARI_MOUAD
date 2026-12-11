# TP 03 — Mini-application de messagerie instantanée (Chat)

Application web de chat en direct développée en **PHP 8 + MySQL (PDO)** permettant à plusieurs utilisateurs de choisir un pseudonyme et d'échanger dans un salon partagé avec actualisation automatique et manuelle.

## Fonctionnalités

- **Choix d'un pseudonyme** : validation stricte et stockage sécurisé en `$_SESSION` avant toute publication de message, avec possibilité de changer de pseudonyme à tout moment (`POST`).
- **Publication instantanée en `POST`** : zone de saisie avec compteur de caractères (`500` max), envoi asynchrone via `fetch` (ou formulaire `POST` classique avec PRG si JavaScript est désactivé).
- **Horodatage et affichage chronologique des N derniers messages** : sélecteur des `15`, `30`, `50` ou `100` messages les plus récents restitués dans l'ordre chronologique.
- **Actualisation automatique ou manuelle** : rafraîchissement automatique toutes les `3 secondes` (activable/désactivable) et bouton **Actualiser** manuel.

## Mesures de sécurité implémentées

1. **Protection contre les injections SQL (SQLi)** :
   - Connexion `PDO` avec `PDO::ATTR_EMULATE_PREPARES => false` (requêtes préparées natives MySQL).
   - Toutes les requêtes (`INSERT`, `SELECT`, `LIMIT`) utilisent des paramètres liés (`prepare` / `execute` / `bindValue(..., PDO::PARAM_INT)`).
   - Validation de `limit` par liste blanche stricte (`[15, 30, 50, 100]`).
2. **Protection contre les failles XSS** :
   - Échappement systématique de toutes les sorties HTML via `e()` (`htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')`).
   - Côté JavaScript (`assets/chat.js`), construction du DOM exclusivement via `document.createElement` et `textContent` / `createTextNode` (aucun `innerHTML`).
   - Encodage JSON sécurisé avec `JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT`.
   - En-tête `Content-Security-Policy` strict (`script-src 'self'; style-src 'self'; frame-ancestors 'none'`).
3. **CSRF, Session & Anti-flood** :
   - Jeton CSRF vérifié en temps constant (`hash_equals`) sur chaque requête `POST` (y compris `api.php`).
   - Cookies de session durcis (`HttpOnly`, `SameSite=Lax`, `use_strict_mode=1`) et régénération d'identifiant lors du choix de pseudonyme.
   - Limitation de débit par session (`check_rate_limit()`) et validation stricte des caractères de contrôle.

## Installation et lancement

1. Importer le script SQL `sql/schema.sql` dans MySQL / MariaDB :
   ```sql
   SOURCE sql/schema.sql;
   ```
2. Adapter si besoin les identifiants dans `config/database.php` (ou via `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASS`).
3. Démarrer le serveur PHP intégré depuis le dossier `TP3` :
   ```bash
   php -S localhost:8000
   ```
4. Ouvrir `http://localhost:8000` dans votre navigateur (et éventuellement une seconde fenêtre en navigation privée pour simuler plusieurs utilisateurs).
