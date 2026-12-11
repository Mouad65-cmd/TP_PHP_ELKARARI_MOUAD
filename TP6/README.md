# TP 06 — Interface d'upload et de gestion de fichiers sécurisée

Application PHP 8 + MySQL (PDO) permettant aux utilisateurs de téléverser, prévisualiser, télécharger et supprimer des images et documents sur le serveur avec durcissement complet contre les vulnérabilités courantes (XSS, SQLi, CSRF, path traversal, exécution de scripts uploadés).

## Fonctionnalités implémentées

- **Formulaire d'envoi `enctype="multipart/form-data"`** exploitant `$_FILES` et `move_uploaded_file()`.
- **Contrôle strict côté serveur** :
  - Liste blanche des extensions (`jpg`, `jpeg`, `png`, `gif`, `webp`, `pdf`, `txt`, `csv`, `docx`, `xlsx`).
  - Vérification du type MIME réel via `finfo(FILEINFO_MIME_TYPE)` (sans se fier à `$_FILES['fichier']['type']`).
  - Vérification de la signature binaire (`getimagesize()` pour les images, `%PDF-` pour PDF, `PK\x03\x04` pour DOCX/XLSX, UTF-8 sans octet nul pour TXT/CSV).
  - Taille maximale autorisée : 5 Mo (`UPLOAD_MAX_BYTES`), avec rejet des fichiers vides (0 octet) et détection des dépassements de `post_max_size`.
- **Renommage unique sécurisé** : génération d'un nom serveur aléatoire (`YYYYMMDD_HHMMSS_<24 hex>.<ext>`) via `random_bytes(12)` empêchant tout écrasement, double extension exécutable ou traversée de chemin.
- **Galerie & gestion des fichiers** :
  - Aperçu direct des images via `download.php?id=...&mode=preview`.
  - Téléchargement forcé (`Content-Disposition: attachment`) et filtrage par catégorie (`Tous`, `Images`, `Documents`) + recherche.
  - Suppression synchronisée en base MySQL et sur le disque via requête `POST` protégée par jeton CSRF.
- **Gestion explicite des codes d'erreur PHP** : `UPLOAD_ERR_INI_SIZE`, `UPLOAD_ERR_FORM_SIZE`, `UPLOAD_ERR_PARTIAL`, `UPLOAD_ERR_NO_FILE`, `UPLOAD_ERR_NO_TMP_DIR`, `UPLOAD_ERR_CANT_WRITE`, `UPLOAD_ERR_EXTENSION`.

## Mesures de sécurité

1. **Protection contre les failles XSS** :
   - Échappement systématique de toutes les données affichées (`original_name`, `stored_name`, `title`, `mime_type`, messages flash, paramètres de recherche) via `e()` (`htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')`).
   - En-têtes HTTP : `Content-Security-Policy` (`script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
   - Exclusion des fichiers SVG (vecteur XSS) et aucun usage d'`innerHTML` dans `assets/app.js`.
2. **Protection contre les injections SQL (SQLi)** :
   - PDO avec `PDO::ATTR_EMULATE_PREPARES => false` et `PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION`.
   - Toutes les requêtes (`INSERT`, `SELECT`, `COUNT/SUM`, `DELETE`) utilisent des requêtes préparées natives avec liaison explicite des paramètres et échappement des jokers `LIKE`.
3. **Durcissement du stockage** :
   - Dossier `uploads/` protégé par `.htaccess` et `uploads/index.php` (403) ; distribution contrôlée par `download.php` avec `realpath()`.

## Installation et lancement

1. Importer le schéma SQL dans MySQL / MariaDB :
   ```sql
   SOURCE sql/schema.sql;
   ```
2. Configurer si besoin les identifiants dans `config/database.php` (ou via les variables d'environnement `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASS`).
3. Démarrer le serveur PHP intégré depuis le dossier `TP6` :
   ```bash
   php -S localhost:8000
   ```
4. Ouvrir `http://localhost:8000` dans votre navigateur.
