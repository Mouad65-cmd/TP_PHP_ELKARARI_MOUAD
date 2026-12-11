<?php
declare(strict_types=1);

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/upload_config.php';
require_once __DIR__ . '/includes/upload_service.php';
require_once __DIR__ . '/includes/file_repository.php';

send_security_headers();
init_secure_session();

$dbError = null;
$pdo = null;

try {
    $pdo = getPDO();
} catch (Throwable $e) {
    error_log('[TP6 index] DB connection error: ' . $e->getMessage());
    $dbError = 'Connexion à la base de données impossible. Vérifiez MySQL et importez sql/schema.sql.';
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    if (is_post_max_size_exceeded()) {
        set_flash(
            'danger',
            'Code UPLOAD_ERR_INI_SIZE (post_max_size) : la requête dépasse la taille maximale autorisée par le serveur ('
            . (string) ini_get('post_max_size') . ').'
        );
        header('Location: index.php', true, 303);
        exit;
    }

    $submittedToken = filter_input(INPUT_POST, 'csrf_token', FILTER_UNSAFE_RAW);
    if (!verify_csrf_token(is_string($submittedToken) ? $submittedToken : null)) {
        set_flash('danger', 'Jeton de sécurité CSRF invalide ou expiré. Veuillez réessayer.');
        header('Location: index.php', true, 303);
        exit;
    }

    if (!$pdo instanceof PDO) {
        set_flash('danger', 'Base de données indisponible : opération annulée.');
        header('Location: index.php', true, 303);
        exit;
    }

    $action = filter_input(INPUT_POST, 'action', FILTER_UNSAFE_RAW);

    if ($action === 'upload') {
        $rawTitle = filter_input(INPUT_POST, 'title', FILTER_UNSAFE_RAW);
        $fileEntry = $_FILES['fichier'] ?? [];

        if (!is_array($fileEntry)) {
            set_flash('danger', 'Code UPLOAD_ERR_NO_FILE (4) : aucun fichier valide n\'a été envoyé.');
            header('Location: index.php', true, 303);
            exit;
        }

        $result = validate_and_store_upload(
            $fileEntry,
            is_string($rawTitle) ? $rawTitle : null
        );

        if (!$result['ok'] || $result['data'] === null) {
            set_flash('danger', (string) ($result['error'] ?? 'Échec du téléversement.'));
            header('Location: index.php', true, 303);
            exit;
        }

        $meta = $result['data'];

        try {
            insert_uploaded_file($pdo, $meta);
            set_flash(
                'success',
                sprintf(
                    'Fichier "%s" téléversé avec succès et renommé en "%s" (%s).',
                    $meta['original_name'],
                    $meta['stored_name'],
                    format_bytes($meta['size_bytes'])
                )
            );
        } catch (Throwable $e) {
            // Nettoyage du fichier physique pour éviter tout fichier orphelin
            delete_stored_file($meta['stored_name']);
            error_log('[TP6 upload] DB insert error: ' . $e->getMessage());
            set_flash('danger', 'Erreur lors de l\'enregistrement en base de données. Le fichier n\'a pas été conservé.');
        }

        header('Location: index.php', true, 303);
        exit;
    }

    if ($action === 'delete') {
        $fileId = filter_input(INPUT_POST, 'id', FILTER_VALIDATE_INT);
        if ($fileId === false || $fileId === null || $fileId <= 0) {
            set_flash('danger', 'Identifiant de fichier invalide pour la suppression.');
            header('Location: index.php', true, 303);
            exit;
        }

        try {
            $record = find_uploaded_file_by_id($pdo, $fileId);
            if ($record === null) {
                set_flash('warning', 'Ce fichier n\'existe plus dans la base de données.');
                header('Location: index.php', true, 303);
                exit;
            }

            $deletedInDb = delete_uploaded_file_by_id($pdo, $fileId);
            if ($deletedInDb) {
                $deletedOnDisk = delete_stored_file((string) $record['stored_name']);
                $message = $deletedOnDisk
                    ? sprintf('Le fichier "%s" a été supprimé du serveur et de la base.', (string) $record['original_name'])
                    : sprintf('L\'entrée "%s" a été supprimée (fichier physique déjà absent).', (string) $record['original_name']);
                set_flash('success', $message);
            } else {
                set_flash('warning', 'Aucune suppression effectuée.');
            }
        } catch (Throwable $e) {
            error_log('[TP6 delete] DB delete error: ' . $e->getMessage());
            set_flash('danger', 'Erreur lors de la suppression du fichier.');
        }

        header('Location: index.php', true, 303);
        exit;
    }

    set_flash('danger', 'Action demandée non reconnue.');
    header('Location: index.php', true, 303);
    exit;
}

$rawType = filter_input(INPUT_GET, 'type', FILTER_UNSAFE_RAW);
$activeType = in_array($rawType, ['image', 'document'], true) ? $rawType : 'all';

$rawSearch = filter_input(INPUT_GET, 'q', FILTER_UNSAFE_RAW);
$searchQuery = is_string($rawSearch) ? mb_substr(trim($rawSearch), 0, 100, 'UTF-8') : '';

$flash = get_flash();
$stats = [
    'total_count'    => 0,
    'image_count'    => 0,
    'document_count' => 0,
    'total_bytes'    => 0,
];
$files = [];

if ($pdo instanceof PDO) {
    try {
        $stats = get_upload_stats($pdo);
        $files = list_uploaded_files(
            $pdo,
            $activeType === 'all' ? null : $activeType,
            $searchQuery
        );
    } catch (Throwable $e) {
        error_log('[TP6 list] DB query error: ' . $e->getMessage());
        $dbError = 'Impossible de charger les fichiers. Vérifiez que la table uploaded_files existe (sql/schema.sql).';
    }
}

$allowedTypes = get_allowed_file_types();
$acceptAttr = '.' . implode(',.', array_keys($allowedTypes));
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TP 06 — Gestionnaire d'upload sécurisé</title>
    <link rel="stylesheet" href="assets/style.css">
    <script src="assets/app.js" defer></script>
</head>
<body>
    <main class="page-shell">
        <header class="hero">
            <span class="hero-badge">TP 06 · Upload sécurisé</span>
            <h1>Téléversement &amp; galerie de fichiers</h1>
        </header>

        <?php if ($dbError !== null): ?>
            <div class="alert alert-danger" role="alert">
                <strong>Erreur d'initialisation</strong>
                <?= e($dbError) ?>
            </div>
        <?php endif; ?>

        <?php if ($flash !== null): ?>
            <div class="alert alert-<?= e($flash['type']) ?>" role="alert">
                <strong>
                    <?= $flash['type'] === 'success' ? 'Opération réussie' : ($flash['type'] === 'warning' ? 'Information' : 'Erreur de téléversement') ?>
                </strong>
                <?= e($flash['message']) ?>
            </div>
        <?php endif; ?>

        <section class="stats-grid" aria-label="Statistiques des fichiers">
            <article class="stat-card">
                <span class="stat-label">Total fichiers</span>
                <strong class="stat-value"><?= e((string) $stats['total_count']) ?></strong>
            </article>
            <article class="stat-card">
                <span class="stat-label">Images</span>
                <strong class="stat-value"><?= e((string) $stats['image_count']) ?></strong>
            </article>
            <article class="stat-card">
                <span class="stat-label">Documents</span>
                <strong class="stat-value"><?= e((string) $stats['document_count']) ?></strong>
            </article>
            <article class="stat-card">
                <span class="stat-label">Espace utilisé</span>
                <strong class="stat-value"><?= e(format_bytes($stats['total_bytes'])) ?></strong>
            </article>
        </section>

        <section class="card upload-card" aria-labelledby="upload-heading">
            <div class="section-head">
                <h2 id="upload-heading">Importer un fichier</h2>
                <span class="limit-pill">Max <?= e(format_bytes(UPLOAD_MAX_BYTES)) ?></span>
            </div>

            <form
                id="upload-form"
                class="upload-form"
                method="post"
                action="index.php"
                enctype="multipart/form-data"
            >
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="upload">
                <input type="hidden" name="MAX_FILE_SIZE" value="<?= e((string) UPLOAD_MAX_BYTES) ?>">

                <div class="field-group">
                    <label for="title">Titre ou description <span class="optional">(optionnel, max 120 caractères)</span></label>
                    <input
                        type="text"
                        id="title"
                        name="title"
                        maxlength="120"
                        placeholder="Ex. : Maquette page d'accueil, Contrat signé..."
                    >
                </div>

                <div class="dropzone" id="dropzone">
                    <input
                        type="file"
                        id="fichier"
                        name="fichier"
                        class="file-input"
                        accept="<?= e($acceptAttr) ?>"
                        required
                    >
                    <label for="fichier" class="dropzone-label">
                        <span class="dropzone-title">Choisir un fichier ou le déposer ici</span>
                        <span class="dropzone-subtitle" id="selected-file-info">
                            Images : JPG, PNG, GIF, WebP · Documents : PDF, TXT, CSV, DOCX, XLSX (max 5 Mo)
                        </span>
                    </label>
                </div>

                <p class="client-hint" id="client-file-warning" role="status" hidden></p>

                <div class="form-actions">
                    <button type="submit" class="btn btn-primary">Téléverser sur le serveur</button>
                </div>
            </form>
        </section>

        <section class="card gallery-card" aria-labelledby="gallery-heading">
            <div class="gallery-toolbar">
                <div>
                    <h2 id="gallery-heading">Fichiers importés</h2>
                    <p class="toolbar-subtitle">
                        Aperçu direct pour les images et téléchargement sécurisé avec en-têtes <code>nosniff</code>.
                    </p>
                </div>

                <form class="filter-bar" method="get" action="index.php">
                    <div class="filter-tabs" role="navigation" aria-label="Filtrer par catégorie">
                        <a
                            href="index.php<?= $searchQuery !== '' ? '?q=' . e(rawurlencode($searchQuery)) : '' ?>"
                            class="filter-tab <?= $activeType === 'all' ? 'active' : '' ?>"
                        >Tous</a>
                        <a
                            href="index.php?type=image<?= $searchQuery !== '' ? '&q=' . e(rawurlencode($searchQuery)) : '' ?>"
                            class="filter-tab <?= $activeType === 'image' ? 'active' : '' ?>"
                        >Images</a>
                        <a
                            href="index.php?type=document<?= $searchQuery !== '' ? '&q=' . e(rawurlencode($searchQuery)) : '' ?>"
                            class="filter-tab <?= $activeType === 'document' ? 'active' : '' ?>"
                        >Documents</a>
                    </div>

                    <div class="search-group">
                        <?php if ($activeType !== 'all'): ?>
                            <input type="hidden" name="type" value="<?= e($activeType) ?>">
                        <?php endif; ?>
                        <label for="q" class="sr-only">Rechercher un fichier</label>
                        <input
                            type="search"
                            id="q"
                            name="q"
                            value="<?= e($searchQuery) ?>"
                            maxlength="100"
                            placeholder="Rechercher par nom ou titre..."
                        >
                        <button type="submit" class="btn btn-secondary">Filtrer</button>
                    </div>
                </form>
            </div>

            <?php if ($files === []): ?>
                <div class="empty-state">
                    <p>
                        <?= $searchQuery !== '' || $activeType !== 'all'
                            ? 'Aucun fichier ne correspond à votre recherche.'
                            : 'Aucun fichier téléversé pour le moment. Utilisez le formulaire ci-dessus pour importer votre premier fichier.' ?>
                    </p>
                </div>
            <?php else: ?>
                <div class="files-grid">
                    <?php foreach ($files as $item): ?>
                        <?php
                            $itemId = (int) $item['id'];
                            $isImage = ($item['category'] === 'image');
                            $extUpper = strtoupper((string) $item['extension']);
                            $displayTitle = !empty($item['title']) ? (string) $item['title'] : (string) $item['original_name'];
                        ?>
                        <article class="file-card">
                            <div class="file-preview">
                                <?php if ($isImage): ?>
                                    <a href="download.php?id=<?= e((string) $itemId) ?>&amp;mode=preview" target="_blank" rel="noopener noreferrer" title="Ouvrir l'aperçu">
                                        <img
                                            src="download.php?id=<?= e((string) $itemId) ?>&amp;mode=preview"
                                            alt="<?= e($displayTitle) ?>"
                                            loading="lazy"
                                        >
                                    </a>
                                <?php else: ?>
                                    <div class="doc-badge doc-badge-<?= e(strtolower((string) $item['extension'])) ?>">
                                        <span><?= e($extUpper) ?></span>
                                    </div>
                                <?php endif; ?>
                                <span class="category-chip <?= $isImage ? 'chip-image' : 'chip-doc' ?>">
                                    <?= $isImage ? 'Image' : 'Document' ?>
                                </span>
                            </div>

                            <div class="file-body">
                                <h3 class="file-title" title="<?= e($displayTitle) ?>"><?= e($displayTitle) ?></h3>
                                <?php if (!empty($item['title'])): ?>
                                    <p class="file-original" title="<?= e((string) $item['original_name']) ?>">
                                        Nom d'origine : <?= e((string) $item['original_name']) ?>
                                    </p>
                                <?php endif; ?>

                                <dl class="file-meta">
                                    <div>
                                        <dt>Nom serveur</dt>
                                        <dd><code title="<?= e((string) $item['stored_name']) ?>"><?= e((string) $item['stored_name']) ?></code></dd>
                                    </div>
                                    <div>
                                        <dt>Type MIME</dt>
                                        <dd><?= e((string) $item['mime_type']) ?></dd>
                                    </div>
                                    <div>
                                        <dt>Taille</dt>
                                        <dd><?= e(format_bytes((int) $item['size_bytes'])) ?></dd>
                                    </div>
                                    <div>
                                        <dt>Importé le</dt>
                                        <dd><?= e((string) $item['created_at']) ?></dd>
                                    </div>
                                </dl>
                            </div>

                            <div class="file-actions">
                                <a class="btn btn-secondary btn-sm" href="download.php?id=<?= e((string) $itemId) ?>">
                                    Télécharger
                                </a>

                                <form
                                    method="post"
                                    action="index.php"
                                    class="delete-form"
                                    data-confirm-delete="<?= e((string) $item['original_name']) ?>"
                                >
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="delete">
                                    <input type="hidden" name="id" value="<?= e((string) $itemId) ?>">
                                    <button type="submit" class="btn btn-danger btn-sm">Supprimer</button>
                                </form>
                            </div>
                        </article>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </section>
    </main>
</body>
</html>
