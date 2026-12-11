# TP 04 — Formulaire d'inscription sécurisé

Application PHP 8 + MySQL (PDO) mettant en œuvre un formulaire d'inscription complet avec contrôle rigoureux et assainissement des entrées côté serveur, échappement systématique des sorties contre les failles XSS et persistance par requêtes préparées contre les injections SQL.

## Fonctionnalités

- **Vérification des champs obligatoires** : prénom, nom, nom d'utilisateur, e-mail, téléphone, pays, mot de passe, confirmation et acceptation des conditions.
- **Validation du format d'e-mail, d'URL et des motifs** :
  - `filter_input(INPUT_POST, ...)` pour la lecture des champs soumis.
  - `filter_var(..., FILTER_VALIDATE_EMAIL)` pour l'adresse e-mail.
  - `filter_var(..., FILTER_VALIDATE_URL)` + contrôle strict du schéma (`http` / `https`) pour l'URL optionnelle (blocage des liens `javascript:` / `data:`).
  - `preg_match()` pour les noms Unicode, le nom d'utilisateur, le numéro de téléphone et la robustesse du mot de passe.
- **Contrôle de la robustesse du mot de passe** : au moins 10 caractères, 1 minuscule, 1 majuscule, 1 chiffre, 1 caractère spécial, aucun espace, et interdiction d'inclure le nom d'utilisateur ou l'adresse e-mail.
- **Affichage ciblé des messages d'erreur** : message dédié directement sous chaque champ invalide (`aria-invalid="true"`, `aria-describedby`, `role="alert"`).
- **Conservation des valeurs valides** : en cas d'erreur partielle, toutes les valeurs saisies (hors mots de passe) sont conservées et réaffichées en sécurité.
- **Récapitulatif sécurisé après validation** : pattern Post-Redirect-Get (`PRG`), relecture depuis MySQL par requête préparée sans exposer `password_hash`, et échappement complet via `htmlspecialchars()`.

## Mesures de sécurité implémentées

1. **Protection contre les failles XSS** :
   - Fonction `e()` encapsulant `htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` sur **toutes** les sorties HTML (valeurs réaffichées, options, erreurs, récapitulatif).
   - En-têtes HTTP de sécurité : `Content-Security-Policy` (`script-src 'self'; style-src 'self'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
   - JavaScript (`assets/app.js`) sans `innerHTML` (utilisation exclusive de `textContent` et `classList`).
2. **Protection contre les injections SQL (SQLi)** :
   - Connexion PDO avec `PDO::ATTR_EMULATE_PREPARES => false` et `PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION`.
   - Toutes les requêtes (`SELECT` de détection de doublon, `INSERT`, `SELECT` du récapitulatif) utilisent des requêtes préparées natives avec paramètres liés.
3. **Protection CSRF, sessions & mots de passe** :
   - Jeton CSRF aléatoire vérifié via `hash_equals()`.
   - Cookies de session durcis (`HttpOnly`, `SameSite=Lax`, `use_strict_mode=1`) et régénération d'identifiant (`session_regenerate_id(true)`) après inscription.
   - Mots de passe hachés via `password_hash(..., PASSWORD_DEFAULT)`.

## Installation et lancement

1. Importer le schéma SQL dans MySQL / MariaDB :
   ```sql
   SOURCE sql/schema.sql;
   ```
2. Ajuster si nécessaire les identifiants dans `config/database.php` (ou via `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASS`).
3. Démarrer le serveur PHP intégré depuis le dossier `TP4` :
   ```bash
   php -S localhost:8000
   ```
4. Ouvrir `http://localhost:8000` dans un navigateur.
