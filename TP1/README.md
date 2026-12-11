# TP 01 — Interface CRUD sécurisée (PHP 8 + MySQL PDO)

Application web CRUD permettant de gérer des produits via les 4 opérations fondamentales (`INSERT`, `SELECT`, `UPDATE`, `DELETE`) tout en appliquant les bonnes pratiques de sécurité.

## Fonctionnalités

- **Ajout (`INSERT`)** : formulaire d'ajout avec validation serveur et message de confirmation (pattern Post-Redirect-Get).
- **Liste, recherche & tri (`SELECT`)** : tableau récapitulatif avec barre de recherche (`LIKE` préparé) et tri par colonne (liste blanche stricte).
- **Modification (`UPDATE`)** : page dédiée `edit.php` pré-remplie avec les données de l'enregistrement.
- **Suppression (`DELETE`)** : bouton de suppression avec modale de confirmation préalable et requête `POST` protégée par jeton CSRF.

## Mesures de sécurité implémentées

1. **Injections SQL (SQLi)** :
   - Connexion `PDO` avec `PDO::ATTR_EMULATE_PREPARES => false` (vraies requêtes préparées MySQL).
   - Toutes les requêtes (`INSERT`, `SELECT`, `UPDATE`, `DELETE`) utilisent des paramètres liés (`prepare` / `execute`).
   - Le tri (`ORDER BY`) passe par une liste blanche de colonnes et de directions (`ASC` / `DESC`).
   - Les caractères spéciaux `%` et `_` dans la recherche `LIKE` sont échappés via `escape_like()`.
2. **Failles XSS** :
   - Échappement systématique de toutes les sorties HTML via `e()` (`htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')`).
   - Côté JavaScript, la modale de confirmation utilise `textContent` (jamais `innerHTML`).
3. **CSRF & Session** :
   - Jeton CSRF vérifié par `hash_equals()` sur toutes les requêtes `POST` (ajout, modification, suppression).
   - Cookies de session configurés avec `httponly` et `samesite=Lax`.

## Installation et lancement

1. Importer le script SQL `sql/schema.sql` dans MySQL / MariaDB :
   ```sql
   SOURCE sql/schema.sql;
   ```
2. Adapter les identifiants dans `config/database.php` (ou via les variables d'environnement `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASS`).
3. Démarrer le serveur PHP intégré depuis le dossier du projet :
   ```bash
   php -S localhost:8000
   ```
4. Ouvrir `http://localhost:8000` dans votre navigateur.
