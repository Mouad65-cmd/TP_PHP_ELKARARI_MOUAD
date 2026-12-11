<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/produit_repository.php';

init_secure_session();

// En-têtes de sécurité HTTP de base
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('Referrer-Policy: strict-origin-when-cross-origin');

$errors = [];
$formData = [
    'nom'         => '',
    'categorie'   => '',
    'prix'        => '',
    'quantite'    => '',
    'description' => '',
];

$dbError = null;
$produits = [];

$search = trim((string) ($_GET['q'] ?? ''));
$sort = (string) ($_GET['sort'] ?? 'id');
$dir = strtolower((string) ($_GET['dir'] ?? 'desc')) === 'asc' ? 'asc' : 'desc';

try {
    $pdo = getPDO();

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
            $errors[] = 'Jeton de sécurité invalide. Veuillez recharger la page et réessayer.';
        } else {
            $validation = validate_produit_input($_POST);
            $errors = $validation['errors'];
            $formData = [
                'nom'         => (string) ($_POST['nom'] ?? ''),
                'categorie'   => (string) ($_POST['categorie'] ?? ''),
                'prix'        => (string) ($_POST['prix'] ?? ''),
                'quantite'    => (string) ($_POST['quantite'] ?? ''),
                'description' => (string) ($_POST['description'] ?? ''),
            ];

            if ($errors === []) {
                create_produit($pdo, $validation['data']);
                set_flash('success', 'Le produit « ' . $validation['data']['nom'] . ' » a été ajouté avec succès.');
                header('Location: index.php');
                exit;
            }
        }
    }

    $produits = find_produits($pdo, $search, $sort, $dir);
} catch (Throwable $e) {
    error_log('[TP01 CRUD] Erreur PDO : ' . $e->getMessage());
    $dbError = 'Impossible de se connecter à la base de données MySQL. Vérifiez votre configuration dans config/database.php et que sql/schema.sql a bien été importé.';
}

$flash = get_flash();

// Indicateurs synthétiques calculés côté serveur
$totalProduits = count($produits);
$totalStock = 0;
$valeurStock = 0.0;
foreach ($produits as $p) {
    $q = (int) $p['quantite'];
    $totalStock += $q;
    $valeurStock += ((float) $p['prix']) * $q;
}

/**
 * Construit l'URL de tri pour une colonne donnée.
 */
function sort_url(string $column, string $currentSort, string $currentDir, string $search): string
{
    $nextDir = ($currentSort === $column && $currentDir === 'asc') ? 'desc' : 'asc';
    $params = [
        'sort' => $column,
        'dir'  => $nextDir,
    ];
    if ($search !== '') {
        $params['q'] = $search;
    }
    return 'index.php?' . http_build_query($params);
}

/**
 * Retourne l'indicateur visuel de tri pour une colonne.
 */
function sort_indicator(string $column, string $currentSort, string $currentDir): string
{
    if ($currentSort !== $column) {
        return '<span class="sort-icon muted">⇅</span>';
    }
    return $currentDir === 'asc'
        ? '<span class="sort-icon">▲</span>'
        : '<span class="sort-icon">▼</span>';
}

/**
 * Retourne la classe CSS de badge selon le niveau de stock.
 */
function stock_badge_class(int $quantite): string
{
    if ($quantite <= 0) {
        return 'stock-out';
    }
    if ($quantite <= 10) {
        return 'stock-low';
    }
    return 'stock-ok';
}
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TP 01 — Gestion des produits (CRUD sécurisé)</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <header class="topbar">
        <div class="container topbar-inner">
            <div class="brand">
                <div>
                    <span class="badge">TP 01 • PHP 8 / MySQL PDO</span>
                    <h1>Inventaire &amp; Gestion des produits</h1>
                </div>
            </div>
            <div class="security-pills" aria-label="Mesures de sécurité actives">
                <span class="sec-pill"><span class="sec-dot"></span>Requêtes préparées</span>
                <span class="sec-pill"><span class="sec-dot"></span>Anti-XSS</span>
                <span class="sec-pill"><span class="sec-dot"></span>Protection CSRF</span>
            </div>
        </div>
    </header>

    <main class="container">
        <?php if ($flash !== null): ?>
            <div class="alert alert-<?= e($flash['type']) ?>" role="status">
                <?= e($flash['message']) ?>
            </div>
        <?php endif; ?>

        <?php if ($dbError !== null): ?>
            <div class="alert alert-error" role="alert">
                <?= e($dbError) ?>
            </div>
        <?php endif; ?>

        <?php if ($errors !== []): ?>
            <div class="alert alert-error" role="alert">
                <strong>Veuillez corriger les erreurs suivantes :</strong>
                <ul>
                    <?php foreach ($errors as $error): ?>
                        <li><?= e($error) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <!-- Bandeau KPI -->
        <section class="kpi-grid" aria-label="Résumé de l'inventaire">
            <div class="kpi-card">
                <div class="kpi-icon" aria-hidden="true">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <rect width="7" height="7" x="3" y="3" rx="1"/>
                        <rect width="7" height="7" x="14" y="3" rx="1"/>
                        <rect width="7" height="7" x="14" y="14" rx="1"/>
                        <rect width="7" height="7" x="3" y="14" rx="1"/>
                    </svg>
                </div>
                <div>
                    <div class="kpi-label">Références</div>
                    <div class="kpi-value"><?= e($totalProduits) ?></div>
                </div>
            </div>

            <div class="kpi-card">
                <div class="kpi-icon" aria-hidden="true">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M16 16h6"/>
                        <path d="M19 13v6"/>
                        <path d="M21 10V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l2-1.14"/>
                        <path d="m7.5 4.27 9 5.15"/>
                        <polyline points="3.29 7 12 12 20.71 7"/>
                        <line x1="12" x2="12" y1="22" y2="12"/>
                    </svg>
                </div>
                <div>
                    <div class="kpi-label">Unités en stock</div>
                    <div class="kpi-value"><?= e($totalStock) ?></div>
                </div>
            </div>

            <div class="kpi-card">
                <div class="kpi-icon" aria-hidden="true">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <line x1="12" x2="12" y1="2" y2="22"/>
                        <path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/>
                    </svg>
                </div>
                <div>
                    <div class="kpi-label">Valeur du stock</div>
                    <div class="kpi-value"><?= e(number_format($valeurStock, 2, ',', ' ')) ?> €</div>
                </div>
            </div>
        </section>

        <div class="layout-grid">
            <!-- Formulaire d'ajout (CREATE) -->
            <section class="card">
                <div class="card-title-row">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#4f46e5" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <circle cx="12" cy="12" r="10"/>
                        <path d="M8 12h8"/>
                        <path d="M12 8v8"/>
                    </svg>
                    <h2>Ajouter un produit</h2>
                </div>
                <form method="post" action="index.php" class="form-stack" novalidate>
                    <?= csrf_field() ?>

                    <div class="form-group">
                        <label for="nom">Nom du produit <span class="required">*</span></label>
                        <input
                            type="text"
                            id="nom"
                            name="nom"
                            maxlength="120"
                            required
                            value="<?= e($formData['nom']) ?>"
                            placeholder="Ex. Clavier mécanique"
                        >
                    </div>

                    <div class="form-group">
                        <label for="categorie">Catégorie <span class="required">*</span></label>
                        <input
                            type="text"
                            id="categorie"
                            name="categorie"
                            maxlength="80"
                            required
                            value="<?= e($formData['categorie']) ?>"
                            placeholder="Ex. Périphériques"
                        >
                    </div>

                    <div class="form-row">
                        <div class="form-group">
                            <label for="prix">Prix (€) <span class="required">*</span></label>
                            <input
                                type="number"
                                id="prix"
                                name="prix"
                                step="0.01"
                                min="0"
                                required
                                value="<?= e($formData['prix']) ?>"
                                placeholder="0.00"
                            >
                        </div>

                        <div class="form-group">
                            <label for="quantite">Quantité <span class="required">*</span></label>
                            <input
                                type="number"
                                id="quantite"
                                name="quantite"
                                min="0"
                                step="1"
                                required
                                value="<?= e($formData['quantite']) ?>"
                                placeholder="0"
                            >
                        </div>
                    </div>

                    <div class="form-group">
                        <label for="description">Description</label>
                        <textarea
                            id="description"
                            name="description"
                            rows="3"
                            maxlength="2000"
                            placeholder="Caractéristiques principales..."
                        ><?= e($formData['description']) ?></textarea>
                    </div>

                    <button type="submit" class="btn btn-primary">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                            <path d="M5 12h14"/>
                            <path d="M12 5v14"/>
                        </svg>
                        Ajouter le produit
                    </button>
                </form>
            </section>

            <!-- Tableau récapitulatif (READ + SEARCH + SORT + UPDATE + DELETE) -->
            <section class="card">
                <div class="card-header">
                    <h2>
                        Catalogue produits
                        <span class="count-pill"><?= e($totalProduits) ?></span>
                    </h2>
                    <form method="get" action="index.php" class="search-form">
                        <input type="hidden" name="sort" value="<?= e($sort) ?>">
                        <input type="hidden" name="dir" value="<?= e($dir) ?>">
                        <div class="search-input-wrap">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                <circle cx="11" cy="11" r="8"/>
                                <path d="m21 21-4.3-4.3"/>
                            </svg>
                            <input
                                type="search"
                                name="q"
                                value="<?= e($search) ?>"
                                placeholder="Rechercher un produit..."
                                aria-label="Rechercher un produit"
                            >
                        </div>
                        <button type="submit" class="btn btn-secondary">Filtrer</button>
                        <?php if ($search !== ''): ?>
                            <a href="index.php" class="btn btn-ghost">Réinitialiser</a>
                        <?php endif; ?>
                    </form>
                </div>

                <?php if ($produits === []): ?>
                    <p class="empty-state">
                        <?= $search !== ''
                            ? 'Aucun produit ne correspond à « ' . e($search) . ' ».'
                            : 'Aucun produit enregistré pour le moment.' ?>
                    </p>
                <?php else: ?>
                    <div class="table-responsive">
                        <table>
                            <thead>
                                <tr>
                                    <th><a href="<?= e(sort_url('id', $sort, $dir, $search)) ?>"># <?= sort_indicator('id', $sort, $dir) ?></a></th>
                                    <th><a href="<?= e(sort_url('nom', $sort, $dir, $search)) ?>">Produit <?= sort_indicator('nom', $sort, $dir) ?></a></th>
                                    <th><a href="<?= e(sort_url('categorie', $sort, $dir, $search)) ?>">Catégorie <?= sort_indicator('categorie', $sort, $dir) ?></a></th>
                                    <th><a href="<?= e(sort_url('prix', $sort, $dir, $search)) ?>">Prix <?= sort_indicator('prix', $sort, $dir) ?></a></th>
                                    <th><a href="<?= e(sort_url('quantite', $sort, $dir, $search)) ?>">Stock <?= sort_indicator('quantite', $sort, $dir) ?></a></th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($produits as $produit): ?>
                                    <?php $qty = (int) $produit['quantite']; ?>
                                    <tr>
                                        <td class="id-cell">#<?= e($produit['id']) ?></td>
                                        <td>
                                            <div class="item-name"><?= e($produit['nom']) ?></div>
                                            <?php if (!empty($produit['description'])): ?>
                                                <div class="item-desc"><?= e($produit['description']) ?></div>
                                            <?php endif; ?>
                                        </td>
                                        <td><span class="tag"><?= e($produit['categorie']) ?></span></td>
                                        <td class="num"><?= e(number_format((float) $produit['prix'], 2, ',', ' ')) ?> €</td>
                                        <td>
                                            <span class="stock-badge <?= e(stock_badge_class($qty)) ?>">
                                                <?= e($qty) ?> u.
                                            </span>
                                        </td>
                                        <td class="actions">
                                            <a
                                                href="edit.php?<?= e(http_build_query(['id' => (int) $produit['id']])) ?>"
                                                class="btn btn-sm btn-secondary"
                                            >Modifier</a>

                                            <form
                                                method="post"
                                                action="delete.php"
                                                class="inline-form js-delete-form"
                                                data-nom="<?= e($produit['nom']) ?>"
                                            >
                                                <?= csrf_field() ?>
                                                <input type="hidden" name="id" value="<?= e($produit['id']) ?>">
                                                <button type="submit" class="btn btn-sm btn-danger-outline">Supprimer</button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </section>
        </div>
    </main>

    <!-- Modale de confirmation de suppression -->
    <div id="confirm-modal" class="modal-backdrop" hidden role="dialog" aria-modal="true" aria-labelledby="modal-title">
        <div class="modal">
            <div class="modal-icon" aria-hidden="true">
                <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M3 6h18"/>
                    <path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/>
                    <path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>
                    <line x1="10" x2="10" y1="11" y2="17"/>
                    <line x1="14" x2="14" y1="11" y2="17"/>
                </svg>
            </div>
            <h3 id="modal-title">Confirmer la suppression</h3>
            <p>Voulez-vous vraiment supprimer le produit <strong id="modal-product-name"></strong> ? Cette action est irréversible.</p>
            <div class="modal-actions">
                <button type="button" id="modal-cancel" class="btn btn-ghost">Annuler</button>
                <button type="button" id="modal-confirm" class="btn btn-danger">Oui, supprimer</button>
            </div>
        </div>
    </div>

    <script>
        (function () {
            const modal = document.getElementById('confirm-modal');
            const productNameEl = document.getElementById('modal-product-name');
            const cancelBtn = document.getElementById('modal-cancel');
            const confirmBtn = document.getElementById('modal-confirm');
            let pendingForm = null;

            document.querySelectorAll('.js-delete-form').forEach(function (form) {
                form.addEventListener('submit', function (event) {
                    event.preventDefault();
                    pendingForm = form;
                    // Utilisation de textContent (jamais innerHTML) pour éviter tout XSS DOM
                    productNameEl.textContent = '« ' + (form.dataset.nom || '') + ' »';
                    modal.hidden = false;
                    confirmBtn.focus();
                });
            });

            function closeModal() {
                modal.hidden = true;
                pendingForm = null;
            }

            cancelBtn.addEventListener('click', closeModal);

            modal.addEventListener('click', function (event) {
                if (event.target === modal) {
                    closeModal();
                }
            });

            document.addEventListener('keydown', function (event) {
                if (event.key === 'Escape' && !modal.hidden) {
                    closeModal();
                }
            });

            confirmBtn.addEventListener('click', function () {
                if (pendingForm) {
                    const formToSubmit = pendingForm;
                    closeModal();
                    formToSubmit.submit();
                }
            });
        })();
    </script>
</body>
</html>
