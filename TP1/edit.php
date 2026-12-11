<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/produit_repository.php';

init_secure_session();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('Referrer-Policy: strict-origin-when-cross-origin');

$id = filter_input(
    $_SERVER['REQUEST_METHOD'] === 'POST' ? INPUT_POST : INPUT_GET,
    'id',
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($id === false || $id === null) {
    set_flash('error', 'Identifiant de produit invalide.');
    header('Location: index.php');
    exit;
}

$errors = [];

try {
    $pdo = getPDO();
    $produit = find_produit_by_id($pdo, $id);

    if ($produit === null) {
        set_flash('error', 'Produit introuvable.');
        header('Location: index.php');
        exit;
    }

    $formData = [
        'nom'         => (string) $produit['nom'],
        'categorie'   => (string) $produit['categorie'],
        'prix'        => (string) $produit['prix'],
        'quantite'    => (string) $produit['quantite'],
        'description' => (string) ($produit['description'] ?? ''),
    ];

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
            $errors[] = 'Jeton de sécurité invalide. Veuillez réessayer.';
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
                update_produit($pdo, $id, $validation['data']);
                set_flash('success', 'Le produit « ' . $validation['data']['nom'] . ' » a été mis à jour.');
                header('Location: index.php');
                exit;
            }
        }
    }
} catch (Throwable $e) {
    error_log('[TP01 CRUD] Erreur PDO edit.php : ' . $e->getMessage());
    set_flash('error', 'Une erreur est survenue lors de l\'accès à la base de données.');
    header('Location: index.php');
    exit;
}
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Modifier le produit #<?= e($id) ?> — TP 01</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <header class="topbar">
        <div class="container topbar-inner">
            <div class="brand">
                <div>
                    <span class="badge">TP 01 • Édition</span>
                    <h1>Modifier le produit #<?= e($id) ?></h1>
                </div>
            </div>
            <a href="index.php" class="btn btn-ghost-light">← Retour au catalogue</a>
        </div>
    </header>

    <main class="container container-narrow">
        <nav class="breadcrumb" aria-label="Fil d'Ariane">
            <a href="index.php">Catalogue</a>
            <span>/</span>
            <span>Modification #<?= e($id) ?></span>
        </nav>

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

        <section class="card">
            <div class="card-title-row">
                <h2>Mettre à jour les informations</h2>
            </div>
            <form method="post" action="edit.php" class="form-stack" novalidate>
                <?= csrf_field() ?>
                <input type="hidden" name="id" value="<?= e($id) ?>">

                <div class="form-group">
                    <label for="nom">Nom du produit <span class="required">*</span></label>
                    <input
                        type="text"
                        id="nom"
                        name="nom"
                        maxlength="120"
                        required
                        value="<?= e($formData['nom']) ?>"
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
                        >
                    </div>
                </div>

                <div class="form-group">
                    <label for="description">Description</label>
                    <textarea
                        id="description"
                        name="description"
                        rows="4"
                        maxlength="2000"
                    ><?= e($formData['description']) ?></textarea>
                </div>

                <div class="form-actions">
                    <a href="index.php" class="btn btn-ghost">Annuler</a>
                    <button type="submit" class="btn btn-primary">Enregistrer les modifications</button>
                </div>
            </form>
        </section>
    </main>
</body>
</html>
