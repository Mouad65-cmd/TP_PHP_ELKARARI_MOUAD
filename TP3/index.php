<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/chat_repository.php';

send_security_headers();
init_secure_session();

$limit = validate_message_limit($_GET['limit'] ?? ($_POST['limit'] ?? CHAT_DEFAULT_LIMIT));
$errors = [];
$dbError = null;
$pseudoDraft = '';
$messageDraft = '';
$messages = [];
$totalMessages = 0;

try {
    $pdo = getPDO();

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
            $errors[] = 'Jeton de sécurité (CSRF) invalide. Veuillez recharger la page et réessayer.';
        } else {
            $action = (string) ($_POST['action'] ?? '');

            if ($action === 'set_pseudo') {
                $pseudoDraft = (string) ($_POST['pseudo'] ?? '');
                $validation = validate_pseudo($pseudoDraft);

                if (!$validation['valid']) {
                    $errors[] = (string) $validation['error'];
                } else {
                    set_current_pseudo($validation['value']);
                    set_flash('success', 'Bienvenue dans le salon sous le pseudonyme « ' . $validation['value'] . ' ».');
                    header('Location: index.php?limit=' . $limit);
                    exit;
                }
            } elseif ($action === 'change_pseudo') {
                clear_current_pseudo();
                set_flash('info', 'Vous pouvez maintenant choisir un nouveau pseudonyme.');
                header('Location: index.php?limit=' . $limit);
                exit;
            } elseif ($action === 'send_message') {
                $activePseudo = get_current_pseudo();
                $messageDraft = (string) ($_POST['message'] ?? '');

                if ($activePseudo === null) {
                    $errors[] = 'Veuillez d\'abord choisir un pseudonyme avant d\'envoyer un message.';
                } elseif (!check_rate_limit()) {
                    $errors[] = 'Vous envoyez des messages trop rapidement. Patientez quelques secondes.';
                } else {
                    $validation = validate_chat_message($messageDraft);
                    if (!$validation['valid']) {
                        $errors[] = (string) $validation['error'];
                    } else {
                        create_chat_message($pdo, $activePseudo, $validation['value']);
                        header('Location: index.php?limit=' . $limit);
                        exit;
                    }
                }
            } else {
                $errors[] = 'Action demandée invalide.';
            }
        }
    }

    $messages = get_recent_messages($pdo, $limit);
    $totalMessages = count_total_messages($pdo);
} catch (Throwable $e) {
    error_log('[TP03 Chat] Erreur PDO : ' . $e->getMessage());
    $dbError = 'Impossible de se connecter à la base de données MySQL. Vérifiez votre configuration dans config/database.php et que sql/schema.sql a bien été importé.';
}

$currentPseudo = get_current_pseudo();
$flash = get_flash();
$csrfToken = csrf_token();
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TP 03 — Messagerie instantanée sécurisée (Chat)</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<header class="topbar">
    <div class="container topbar-inner">
        <div class="brand">
            <span class="badge">TP 03 · PHP 8 &amp; MySQL PDO</span>
            <h1>Salon de discussion instantanée</h1>
            <p class="subtitle">
                Échanges en direct en HTTP <code>POST</code> · Persistance MySQL · Requêtes préparées &amp; protection XSS
            </p>
        </div>

        <div class="topbar-status">
            <?php if ($currentPseudo !== null): ?>
                <div class="pseudo-pill">
                    <span class="avatar avatar-<?= e((string) pseudo_avatar_index($currentPseudo)) ?>">
                        <?= e(mb_strtoupper(mb_substr($currentPseudo, 0, 1, 'UTF-8'), 'UTF-8')) ?>
                    </span>
                    <div class="pseudo-meta">
                        <span class="pseudo-label">Connecté en tant que</span>
                        <strong class="pseudo-name"><?= e($currentPseudo) ?></strong>
                    </div>
                    <form method="POST" action="index.php?limit=<?= e((string) $limit) ?>" class="inline-form">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="change_pseudo">
                        <button type="submit" class="btn btn-ghost btn-sm">Changer</button>
                    </form>
                </div>
            <?php else: ?>
                <span class="guest-badge">Aucun pseudonyme sélectionné</span>
            <?php endif; ?>
        </div>
    </div>
</header>

<main class="container chat-layout">
    <?php if ($dbError !== null): ?>
        <div class="alert alert-danger" role="alert">
            <strong>Base de données indisponible :</strong> <?= e($dbError) ?>
        </div>
    <?php endif; ?>

    <?php if ($flash !== null): ?>
        <div class="alert alert-<?= e($flash['type'] === 'success' ? 'success' : 'info') ?>" role="status">
            <?= e($flash['message']) ?>
        </div>
    <?php endif; ?>

    <?php if ($errors !== []): ?>
        <div class="alert alert-danger" role="alert">
            <strong>Action impossible :</strong>
            <ul>
                <?php foreach ($errors as $error): ?>
                    <li><?= e($error) ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
    <?php endif; ?>

    <div id="js-alert" class="alert alert-danger hidden" role="alert"></div>

    <?php if ($currentPseudo === null): ?>
        <section class="card pseudo-card" aria-labelledby="pseudo-title">
            <div class="pseudo-card-header">
                <h2 id="pseudo-title">1. Choisissez votre pseudonyme</h2>
                <p>Un pseudonyme est requis avant de pouvoir publier des messages dans le salon.</p>
            </div>
            <form method="POST" action="index.php?limit=<?= e((string) $limit) ?>" class="pseudo-form">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="set_pseudo">
                <div class="pseudo-input-group">
                    <label for="pseudo-input" class="sr-only">Pseudonyme</label>
                    <input
                        type="text"
                        id="pseudo-input"
                        name="pseudo"
                        value="<?= e($pseudoDraft) ?>"
                        minlength="<?= e((string) CHAT_PSEUDO_MIN_LEN) ?>"
                        maxlength="<?= e((string) CHAT_PSEUDO_MAX_LEN) ?>"
                        placeholder="Ex. Mouad, Alice_99..."
                        autocomplete="nickname"
                        required
                    >
                    <button type="submit" class="btn btn-primary">Rejoindre le salon</button>
                </div>
                <p class="field-hint">
                    Entre <?= e((string) CHAT_PSEUDO_MIN_LEN) ?> et <?= e((string) CHAT_PSEUDO_MAX_LEN) ?> caractères
                    (lettres, chiffres, espaces, <code>_</code>, <code>-</code>, <code>.</code>).
                </p>
            </form>
        </section>
    <?php endif; ?>

    <section class="card chat-card" aria-label="Fil de discussion">
        <div class="chat-toolbar">
            <div class="toolbar-title">
                <h2>Fil de discussion</h2>
                <span class="count-pill" id="message-stats">
                    <?= e((string) count($messages)) ?> affichés / <?= e((string) $totalMessages) ?> au total
                </span>
            </div>

            <div class="toolbar-controls">
                <form method="GET" action="index.php" class="limit-form" id="limit-form">
                    <label for="limit-select">Afficher les</label>
                    <select name="limit" id="limit-select">
                        <?php foreach (CHAT_ALLOWED_LIMITS as $allowed): ?>
                            <option value="<?= e((string) $allowed) ?>" <?= $limit === $allowed ? 'selected' : '' ?>>
                                <?= e((string) $allowed) ?> derniers
                            </option>
                        <?php endforeach; ?>
                    </select>
                    <noscript>
                        <button type="submit" class="btn btn-secondary btn-sm">Appliquer</button>
                    </noscript>
                </form>

                <div class="refresh-controls">
                    <label class="toggle-auto" for="auto-refresh-toggle">
                        <input type="checkbox" id="auto-refresh-toggle" checked>
                        <span>Auto (3s)</span>
                    </label>
                    <span class="live-indicator" id="live-status" aria-live="polite">
                        <span class="live-dot"></span>
                        <span id="live-status-text">En direct</span>
                    </span>
                    <a
                        href="index.php?limit=<?= e((string) $limit) ?>"
                        id="manual-refresh-btn"
                        class="btn btn-secondary btn-sm"
                        title="Actualiser le fil de discussion"
                    >
                        Actualiser
                    </a>
                </div>
            </div>
        </div>

        <div
            id="chat-feed"
            class="chat-feed"
            data-limit="<?= e((string) $limit) ?>"
            data-current-pseudo="<?= e($currentPseudo ?? '') ?>"
            data-csrf="<?= e($csrfToken) ?>"
            data-max-len="<?= e((string) CHAT_MESSAGE_MAX_LEN) ?>"
            aria-live="polite"
        >
            <?php if ($messages === []): ?>
                <div class="empty-state" id="empty-state">
                    <p>Aucun message dans ce salon pour le moment.</p>
                    <span>Soyez le premier à lancer la conversation !</span>
                </div>
            <?php else: ?>
                <?php foreach ($messages as $msg): ?>
                    <?php
                        $isMine = $currentPseudo !== null && $msg['pseudo'] === $currentPseudo;
                        $avatarIdx = pseudo_avatar_index($msg['pseudo']);
                        $initial = mb_strtoupper(mb_substr($msg['pseudo'], 0, 1, 'UTF-8'), 'UTF-8');
                    ?>
                    <article class="message-item <?= $isMine ? 'is-mine' : '' ?>" data-message-id="<?= e((string) $msg['id']) ?>">
                        <div class="avatar avatar-<?= e((string) $avatarIdx) ?>" aria-hidden="true">
                            <?= e($initial) ?>
                        </div>
                        <div class="message-bubble">
                            <header class="message-header">
                                <span class="message-author">
                                    <?= e($msg['pseudo']) ?>
                                    <?php if ($isMine): ?>
                                        <span class="self-tag">Vous</span>
                                    <?php endif; ?>
                                </span>
                                <time class="message-time" datetime="<?= e($msg['created_at']) ?>">
                                    <?= e(format_chat_timestamp($msg['created_at'])) ?>
                                </time>
                            </header>
                            <div class="message-body"><?= nl2br(e($msg['message'])) ?></div>
                        </div>
                    </article>
                <?php endforeach; ?>
            <?php endif; ?>
        </div>

        <div class="chat-composer">
            <?php if ($currentPseudo !== null): ?>
                <form method="POST" action="index.php?limit=<?= e((string) $limit) ?>" id="chat-form" class="composer-form">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="send_message">
                    <input type="hidden" name="limit" value="<?= e((string) $limit) ?>">

                    <div class="composer-input-wrap">
                        <label for="message-input" class="sr-only">Votre message</label>
                        <textarea
                            id="message-input"
                            name="message"
                            rows="2"
                            maxlength="<?= e((string) CHAT_MESSAGE_MAX_LEN) ?>"
                            placeholder="Écrivez votre message en tant que <?= e($currentPseudo) ?>... (Entrée pour envoyer)"
                            required
                        ><?= e($messageDraft) ?></textarea>
                        <div class="composer-meta">
                            <span class="composer-hint">Entrée pour publier · Maj+Entrée pour sauter une ligne</span>
                            <span class="char-counter" id="char-counter">
                                <?= e((string) mb_strlen($messageDraft, 'UTF-8')) ?> / <?= e((string) CHAT_MESSAGE_MAX_LEN) ?>
                            </span>
                        </div>
                    </div>

                    <button type="submit" id="send-btn" class="btn btn-primary composer-submit">
                        Envoyer
                    </button>
                </form>
            <?php else: ?>
                <div class="composer-locked">
                    Choisissez un pseudonyme ci-dessus pour activer la zone de saisie et publier des messages.
                </div>
            <?php endif; ?>
        </div>
    </section>

    <footer class="security-footer">
        <span>Mesures de sécurité actives :</span>
        <ul>
            <li>Requêtes préparées PDO (<code>ATTR_EMULATE_PREPARES = false</code>)</li>
            <li>Échappement XSS (<code>htmlspecialchars</code> + DOM via <code>textContent</code>)</li>
            <li>Jeton CSRF (<code>hash_equals</code>) sur chaque <code>POST</code></li>
            <li>En-têtes CSP, <code>X-Frame-Options: DENY</code> &amp; session <code>HttpOnly</code></li>
        </ul>
    </footer>
</main>

<script src="assets/chat.js" defer></script>
</body>
</html>
