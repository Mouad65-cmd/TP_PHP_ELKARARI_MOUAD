<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/captcha.php';
require_once __DIR__ . '/config/database.php';

start_secure_session();

$errors = [];
$successMessage = '';
$dbNotice = '';

$nom = '';
$email = '';
$message = '';
$captchaMode = $_SESSION['captcha']['mode'] ?? CAPTCHA_MODE_ALNUM;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $nom = trim((string) ($_POST['nom'] ?? ''));
    $email = trim((string) ($_POST['email'] ?? ''));
    $message = trim((string) ($_POST['message'] ?? ''));
    $captchaInput = (string) ($_POST['captcha_input'] ?? '');
    $action = (string) ($_POST['action'] ?? 'submit_form');

    $requestedMode = (string) ($_POST['captcha_mode'] ?? $captchaMode);
    if (in_array($requestedMode, [CAPTCHA_MODE_ALNUM, CAPTCHA_MODE_MATH], true)) {
        $captchaMode = $requestedMode;
    }

    // 1. Vérification CSRF
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Jeton de sécurité (CSRF) invalide. Veuillez recharger la page.';
        generate_captcha($captchaMode);
    } elseif ($action === 'refresh_captcha') {
        // Bouton de rafraîchissement sans JavaScript
        generate_captcha($captchaMode);
    } else {
        // 2. Vérification stricte du CAPTCHA AVANT tout traitement du formulaire
        if (!verify_captcha($captchaInput)) {
            $errors[] = 'CAPTCHA incorrect ou expiré. Un nouveau défi vient d\'être généré.';
        } else {
            // 3. Validation des champs utilisateurs
            if ($nom === '' || mb_strlen($nom) > 100) {
                $errors[] = 'Le nom est obligatoire (100 caractères maximum).';
            }

            if ($email === '' || mb_strlen($email) > 190 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
                $errors[] = 'Veuillez saisir une adresse e-mail valide.';
            }

            if ($message === '' || mb_strlen($message) > 2000) {
                $errors[] = 'Le message est obligatoire (2000 caractères maximum).';
            }

            // 4. Traitement sécurisé (requête préparée PDO)
            if (empty($errors)) {
                $dbResult = save_contact_message($nom, $email, $message);
                if ($dbResult['saved']) {
                    $successMessage = 'Votre message a été vérifié et enregistré en toute sécurité.';
                } else {
                    $successMessage = 'Vérification CAPTCHA et validation réussies.';
                    $dbNotice = (string) $dbResult['error'];
                }

                // Réinitialisation des champs après succès
                $nom = '';
                $email = '';
                $message = '';
            }
        }
    }
} else {
    // Initialisation du CAPTCHA au premier chargement
    $current = get_captcha();
    $captchaMode = $current['mode'];
}

$csrfToken = csrf_token();
$recentMessages = get_recent_messages(5);
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TP 02 — Système CAPTCHA sécurisé</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<main class="container">
    <section class="card">
        <h1>TP 02 — Vérification anti-robot (CAPTCHA)</h1>
        <p class="subtitle">
            Formulaire sécurisé avec défi stocké en <code>$_SESSION</code>, vérification stricte avant traitement,
            échappement XSS et requêtes préparées PDO.
        </p>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-danger" role="alert">
                <strong>Échec de la validation :</strong>
                <ul>
                    <?php foreach ($errors as $error): ?>
                        <li><?= e($error) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <?php if ($successMessage !== ''): ?>
            <div class="alert alert-success" role="status">
                <?= e($successMessage) ?>
            </div>
        <?php endif; ?>

        <?php if ($dbNotice !== ''): ?>
            <div class="alert alert-warn" role="status">
                <?= e($dbNotice) ?>
            </div>
        <?php endif; ?>

        <form method="post" action="index.php" autocomplete="off">
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">

            <div class="form-group">
                <label for="nom">Nom complet</label>
                <input
                    type="text"
                    id="nom"
                    name="nom"
                    maxlength="100"
                    required
                    value="<?= e($nom) ?>"
                    placeholder="Ex. : Mouad Elkarari"
                >
            </div>

            <div class="form-group">
                <label for="email">Adresse e-mail</label>
                <input
                    type="email"
                    id="email"
                    name="email"
                    maxlength="190"
                    required
                    value="<?= e($email) ?>"
                    placeholder="exemple@domaine.com"
                >
            </div>

            <div class="form-group">
                <label for="message">Message</label>
                <textarea
                    id="message"
                    name="message"
                    rows="4"
                    maxlength="2000"
                    required
                    placeholder="Votre message..."
                ><?= e($message) ?></textarea>
            </div>

            <div class="captcha-box">
                <div class="form-group">
                    <label for="captcha_mode">Type de défi CAPTCHA</label>
                    <select id="captcha_mode" name="captcha_mode">
                        <option value="<?= e(CAPTCHA_MODE_ALNUM) ?>" <?= $captchaMode === CAPTCHA_MODE_ALNUM ? 'selected' : '' ?>>
                            Code alphanumérique (sensible à la casse)
                        </option>
                        <option value="<?= e(CAPTCHA_MODE_MATH) ?>" <?= $captchaMode === CAPTCHA_MODE_MATH ? 'selected' : '' ?>>
                            Calcul arithmétique (résultat exact)
                        </option>
                    </select>
                </div>

                <label for="captcha_input">Vérification anti-robot</label>
                <div class="captcha-row">
                    <img
                        id="captcha-img"
                        class="captcha-img"
                        src="captcha_image.php?mode=<?= e($captchaMode) ?>&amp;t=<?= time() ?>"
                        alt="Image CAPTCHA anti-robot"
                    >
                    <button
                        type="submit"
                        id="refresh-captcha-btn"
                        name="action"
                        value="refresh_captcha"
                        formnovalidate
                        class="btn btn-secondary"
                        title="Générer un nouveau défi CAPTCHA"
                    >
                        &#8635; Rafraîchir
                    </button>
                </div>

                <div class="form-group" style="margin-top: 0.85rem; margin-bottom: 0;">
                    <input
                        type="text"
                        id="captcha_input"
                        name="captcha_input"
                        required
                        placeholder="Saisissez le code ou le résultat exact"
                    >
                    <span class="hint">
                        Attention : en mode alphanumérique, la casse (majuscules/minuscules) est strictement vérifiée.
                    </span>
                </div>
            </div>

            <button type="submit" name="action" value="submit_form" class="btn btn-primary">
                Envoyer le formulaire
            </button>
        </form>
    </section>

    <?php if (!empty($recentMessages)): ?>
        <section class="card">
            <h2>Derniers messages enregistrés</h2>
            <ul class="message-list">
                <?php foreach ($recentMessages as $item): ?>
                    <li class="message-item">
                        <div class="message-meta">
                            <strong><?= e((string) $item['nom']) ?></strong>
                            (<?= e((string) $item['email']) ?>) —
                            <?= e((string) $item['created_at']) ?>
                        </div>
                        <div><?= nl2br(e((string) $item['message'])) ?></div>
                    </li>
                <?php endforeach; ?>
            </ul>
        </section>
    <?php endif; ?>
</main>

<script>
(function () {
    const img = document.getElementById('captcha-img');
    const refreshBtn = document.getElementById('refresh-captcha-btn');
    const modeSelect = document.getElementById('captcha_mode');
    const input = document.getElementById('captcha_input');

    function reloadCaptcha() {
        const mode = encodeURIComponent(modeSelect.value);
        img.src = 'captcha_image.php?refresh=1&mode=' + mode + '&t=' + Date.now();
        input.value = '';
        input.focus();
    }

    refreshBtn.addEventListener('click', function (event) {
        event.preventDefault();
        reloadCaptcha();
    });

    modeSelect.addEventListener('change', function () {
        reloadCaptcha();
    });
})();
</script>
</body>
</html>
