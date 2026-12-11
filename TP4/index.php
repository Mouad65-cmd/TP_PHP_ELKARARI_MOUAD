<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/validation.php';
require_once __DIR__ . '/includes/user_repository.php';

send_security_headers();
init_secure_session();

$countries = get_allowed_countries();
$values = get_default_form_values();
$errors = [];
$fieldStates = [];
$generalError = null;
$submitted = false;
$summaryUser = null;
$summaryStrengthLabel = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $submitted = true;

    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        $generalError = 'Jeton de sécurité (CSRF) invalide ou expiré. Veuillez recharger la page et réessayer.';
    } else {
        $validation = validate_registration_form();
        $values = $validation['values'];
        $errors = $validation['errors'];
        $fieldStates = $validation['fieldStates'];

        if ($validation['valid']) {
            try {
                $pdo = getPDO();
                $conflicts = find_user_conflicts(
                    $pdo,
                    (string) $values['email'],
                    (string) $values['username']
                );

                if ($conflicts['email_exists']) {
                    $errors['email'] = 'Cette adresse e-mail est déjà associée à un compte.';
                    $fieldStates['email'] = 'invalid';
                }

                if ($conflicts['username_exists']) {
                    $errors['username'] = 'Ce nom d\'utilisateur est déjà utilisé.';
                    $fieldStates['username'] = 'invalid';
                }

                if ($errors === []) {
                    $newUserId = create_user($pdo, $values, $validation['password']);
                    rotate_session_security();
                    $_SESSION['registered_summary'] = [
                        'id'             => $newUserId,
                        'strength_label' => $validation['passwordStrength']['label'],
                    ];
                    set_flash('success', 'Votre inscription a été validée et enregistrée de manière sécurisée.');

                    header('Location: index.php?success=1');
                    exit;
                }
            } catch (PDOException $e) {
                error_log('[TP04 Formulaire] Erreur PDO : ' . $e->getMessage());

                if ((string) $e->getCode() === '23000') {
                    $generalError = 'Un compte utilise déjà cet e-mail ou ce nom d\'utilisateur.';
                } else {
                    $generalError = 'Base de données MySQL indisponible. Vérifiez que MySQL est démarré et que sql/schema.sql a bien été importé.';
                }
            } catch (Throwable $e) {
                error_log('[TP04 Formulaire] Erreur inattendue : ' . $e->getMessage());
                $generalError = 'Une erreur technique est survenue lors de l\'enregistrement.';
            }
        }
    }
} elseif (isset($_GET['success']) && $_GET['success'] === '1' && !empty($_SESSION['registered_summary']) && is_array($_SESSION['registered_summary'])) {
    $summaryMeta = $_SESSION['registered_summary'];
    $summaryId = (int) ($summaryMeta['id'] ?? 0);
    $summaryStrengthLabel = (string) ($summaryMeta['strength_label'] ?? 'Robuste');

    try {
        $pdo = getPDO();
        $summaryUser = find_user_by_id($pdo, $summaryId);
        if ($summaryUser === null) {
            unset($_SESSION['registered_summary']);
        }
    } catch (Throwable $e) {
        error_log('[TP04 Formulaire] Erreur PDO lecture récapitulatif : ' . $e->getMessage());
        $generalError = 'Impossible de charger le récapitulatif depuis la base de données.';
    }
} elseif (isset($_GET['new']) && $_GET['new'] === '1') {
    unset($_SESSION['registered_summary']);
    header('Location: index.php');
    exit;
}

$flash = get_flash();

/**
 * Retourne la classe CSS d'état d'un champ ('is-invalid', 'is-valid' ou '').
 *
 * @param array<string, string> $fieldStates
 */
function field_state_class(array $fieldStates, string $field): string
{
    return match ($fieldStates[$field] ?? '') {
        'invalid' => 'is-invalid',
        'valid'   => 'is-valid',
        default   => '',
    };
}
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TP 04 — Formulaire d'inscription sécurisé</title>
    <link rel="stylesheet" href="assets/style.css">
    <script src="assets/app.js" defer></script>
</head>
<body>
<main class="page-shell">
    <header class="hero">
        <span class="hero-badge">TP 04 · Inscription</span>
        <h1>Formulaire d'inscription</h1>
        <p>Renseignez vos informations ci-dessous pour créer votre compte.</p>
    </header>

    <section class="card">
        <?php if ($flash !== null): ?>
            <div class="alert alert-<?= e($flash['type']) ?>" role="status">
                <?= e($flash['message']) ?>
            </div>
        <?php endif; ?>

        <?php if ($generalError !== null): ?>
            <div class="alert alert-danger" role="alert">
                <strong>Action impossible</strong>
                <?= e($generalError) ?>
            </div>
        <?php endif; ?>

        <?php if ($summaryUser !== null): ?>
            <div class="summary-header">
                <h2>Récapitulatif sécurisé de l'inscription</h2>
                <span class="summary-badge">Compte #<?= e((string) $summaryUser['id']) ?> enregistré</span>
            </div>

            <p class="field-hint" style="margin-bottom: 1rem;">
                Votre compte a bien été créé. Voici le récapitulatif des informations enregistrées.
            </p>

            <dl class="summary-grid">
                <div class="summary-item">
                    <dt>Prénom</dt>
                    <dd><?= e($summaryUser['first_name']) ?></dd>
                </div>

                <div class="summary-item">
                    <dt>Nom</dt>
                    <dd><?= e($summaryUser['last_name']) ?></dd>
                </div>

                <div class="summary-item">
                    <dt>Nom d'utilisateur</dt>
                    <dd>@<?= e($summaryUser['username']) ?></dd>
                </div>

                <div class="summary-item">
                    <dt>Adresse e-mail</dt>
                    <dd><?= e($summaryUser['email']) ?></dd>
                </div>

                <div class="summary-item">
                    <dt>Téléphone</dt>
                    <dd><?= e($summaryUser['phone']) ?></dd>
                </div>

                <div class="summary-item">
                    <dt>Pays</dt>
                    <dd><?= e($countries[(string) $summaryUser['country']] ?? $summaryUser['country']) ?></dd>
                </div>

                <div class="summary-item">
                    <dt>Mot de passe</dt>
                    <dd>•••••••••••• (Haché · <?= e($summaryStrengthLabel) ?>)</dd>
                </div>

                <div class="summary-item">
                    <dt>Date d'inscription</dt>
                    <dd><?= e($summaryUser['created_at']) ?></dd>
                </div>

                <div class="summary-item full-width">
                    <dt>Site web</dt>
                    <dd>
                        <?php
                        $safeWebsite = (string) ($summaryUser['website'] ?? '');
                        $websiteScheme = $safeWebsite !== '' ? strtolower((string) parse_url($safeWebsite, PHP_URL_SCHEME)) : '';
                        ?>
                        <?php if ($safeWebsite !== '' && in_array($websiteScheme, ['http', 'https'], true)): ?>
                            <a href="<?= e($safeWebsite) ?>" target="_blank" rel="noopener noreferrer"><?= e($safeWebsite) ?></a>
                        <?php else: ?>
                            <span class="field-hint">Non renseigné</span>
                        <?php endif; ?>
                    </dd>
                </div>

                <div class="summary-item full-width">
                    <dt>Présentation</dt>
                    <dd>
                        <?php if (!empty($summaryUser['bio'])): ?>
                            <?= nl2br(e($summaryUser['bio']), false) ?>
                        <?php else: ?>
                            <span class="field-hint">Non renseignée</span>
                        <?php endif; ?>
                    </dd>
                </div>
            </dl>

            <div class="form-actions">
                <a class="btn btn-primary" href="index.php?new=1">Effectuer une nouvelle inscription</a>
                <a class="btn btn-secondary" href="index.php">Retour au formulaire</a>
            </div>
        <?php else: ?>
            <?php if ($submitted && $errors !== []): ?>
                <div class="alert alert-danger" role="alert">
                    <strong><?= count($errors) ?> erreur<?= count($errors) > 1 ? 's' : '' ?> détectée<?= count($errors) > 1 ? 's' : '' ?></strong>
                    Veuillez corriger les champs signalés ci-dessous. Vos valeurs valides déjà saisies ont été conservées.
                </div>
            <?php endif; ?>

            <form method="post" action="index.php" novalidate autocomplete="on">
                <?= csrf_field() ?>

                <h2 class="form-section-title">1. Identité &amp; coordonnées</h2>

                <div class="form-grid">
                    <div class="form-group <?= e(field_state_class($fieldStates, 'first_name')) ?>">
                        <label for="first_name">Prénom <span class="required-mark">*</span></label>
                        <input
                            type="text"
                            id="first_name"
                            name="first_name"
                            value="<?= e((string) $values['first_name']) ?>"
                            maxlength="60"
                            autocomplete="given-name"
                            placeholder="Ex. Mouad"
                            aria-invalid="<?= isset($errors['first_name']) ? 'true' : 'false' ?>"
                            <?= isset($errors['first_name']) ? 'aria-describedby="first_name-error"' : '' ?>
                        >
                        <?php if (isset($errors['first_name'])): ?>
                            <p class="field-error" id="first_name-error" role="alert"><?= e($errors['first_name']) ?></p>
                        <?php elseif ($submitted && ($fieldStates['first_name'] ?? '') === 'valid'): ?>
                            <p class="field-valid-badge">✓ Valeur valide conservée</p>
                        <?php endif; ?>
                    </div>

                    <div class="form-group <?= e(field_state_class($fieldStates, 'last_name')) ?>">
                        <label for="last_name">Nom <span class="required-mark">*</span></label>
                        <input
                            type="text"
                            id="last_name"
                            name="last_name"
                            value="<?= e((string) $values['last_name']) ?>"
                            maxlength="60"
                            autocomplete="family-name"
                            placeholder="Ex. El Karari"
                            aria-invalid="<?= isset($errors['last_name']) ? 'true' : 'false' ?>"
                            <?= isset($errors['last_name']) ? 'aria-describedby="last_name-error"' : '' ?>
                        >
                        <?php if (isset($errors['last_name'])): ?>
                            <p class="field-error" id="last_name-error" role="alert"><?= e($errors['last_name']) ?></p>
                        <?php elseif ($submitted && ($fieldStates['last_name'] ?? '') === 'valid'): ?>
                            <p class="field-valid-badge">✓ Valeur valide conservée</p>
                        <?php endif; ?>
                    </div>

                    <div class="form-group <?= e(field_state_class($fieldStates, 'username')) ?>">
                        <label for="username">Nom d'utilisateur <span class="required-mark">*</span></label>
                        <input
                            type="text"
                            id="username"
                            name="username"
                            value="<?= e((string) $values['username']) ?>"
                            maxlength="24"
                            autocomplete="username"
                            placeholder="Ex. mouad_dev"
                            aria-invalid="<?= isset($errors['username']) ? 'true' : 'false' ?>"
                            aria-describedby="username-hint<?= isset($errors['username']) ? ' username-error' : '' ?>"
                        >
                        <p class="field-hint" id="username-hint">3 à 24 caractères : lettres, chiffres, _ ou -.</p>
                        <?php if (isset($errors['username'])): ?>
                            <p class="field-error" id="username-error" role="alert"><?= e($errors['username']) ?></p>
                        <?php elseif ($submitted && ($fieldStates['username'] ?? '') === 'valid'): ?>
                            <p class="field-valid-badge">✓ Valeur valide conservée</p>
                        <?php endif; ?>
                    </div>

                    <div class="form-group <?= e(field_state_class($fieldStates, 'email')) ?>">
                        <label for="email">Adresse e-mail <span class="required-mark">*</span></label>
                        <input
                            type="email"
                            id="email"
                            name="email"
                            value="<?= e((string) $values['email']) ?>"
                            maxlength="190"
                            autocomplete="email"
                            placeholder="Ex. mouad@exemple.com"
                            aria-invalid="<?= isset($errors['email']) ? 'true' : 'false' ?>"
                            <?= isset($errors['email']) ? 'aria-describedby="email-error"' : '' ?>
                        >
                        <?php if (isset($errors['email'])): ?>
                            <p class="field-error" id="email-error" role="alert"><?= e($errors['email']) ?></p>
                        <?php elseif ($submitted && ($fieldStates['email'] ?? '') === 'valid'): ?>
                            <p class="field-valid-badge">✓ Valeur valide conservée</p>
                        <?php endif; ?>
                    </div>

                    <div class="form-group <?= e(field_state_class($fieldStates, 'phone')) ?>">
                        <label for="phone">Téléphone <span class="required-mark">*</span></label>
                        <input
                            type="tel"
                            id="phone"
                            name="phone"
                            value="<?= e((string) $values['phone']) ?>"
                            maxlength="25"
                            autocomplete="tel"
                            placeholder="Ex. +212 6 12 34 56 78"
                            aria-invalid="<?= isset($errors['phone']) ? 'true' : 'false' ?>"
                            <?= isset($errors['phone']) ? 'aria-describedby="phone-error"' : '' ?>
                        >
                        <?php if (isset($errors['phone'])): ?>
                            <p class="field-error" id="phone-error" role="alert"><?= e($errors['phone']) ?></p>
                        <?php elseif ($submitted && ($fieldStates['phone'] ?? '') === 'valid'): ?>
                            <p class="field-valid-badge">✓ Valeur valide conservée</p>
                        <?php endif; ?>
                    </div>

                    <div class="form-group <?= e(field_state_class($fieldStates, 'country')) ?>">
                        <label for="country">Pays <span class="required-mark">*</span></label>
                        <select
                            id="country"
                            name="country"
                            autocomplete="country"
                            aria-invalid="<?= isset($errors['country']) ? 'true' : 'false' ?>"
                            <?= isset($errors['country']) ? 'aria-describedby="country-error"' : '' ?>
                        >
                            <option value="">-- Sélectionner un pays --</option>
                            <?php foreach ($countries as $code => $label): ?>
                                <option
                                    value="<?= e($code) ?>"
                                    <?= $values['country'] === $code ? 'selected' : '' ?>
                                >
                                    <?= e($label) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                        <?php if (isset($errors['country'])): ?>
                            <p class="field-error" id="country-error" role="alert"><?= e($errors['country']) ?></p>
                        <?php elseif ($submitted && ($fieldStates['country'] ?? '') === 'valid'): ?>
                            <p class="field-valid-badge">✓ Sélection conservée</p>
                        <?php endif; ?>
                    </div>
                </div>

                <h2 class="form-section-title">2. Profil complémentaire</h2>

                <div class="form-grid">
                    <div class="form-group full-width <?= e(field_state_class($fieldStates, 'website')) ?>">
                        <label for="website">Site web / Portfolio <span class="optional-tag">(optionnel)</span></label>
                        <input
                            type="url"
                            id="website"
                            name="website"
                            value="<?= e((string) $values['website']) ?>"
                            maxlength="255"
                            autocomplete="url"
                            placeholder="https://mon-portfolio.com"
                            aria-invalid="<?= isset($errors['website']) ? 'true' : 'false' ?>"
                            <?= isset($errors['website']) ? 'aria-describedby="website-error"' : '' ?>
                        >
                        <?php if (isset($errors['website'])): ?>
                            <p class="field-error" id="website-error" role="alert"><?= e($errors['website']) ?></p>
                        <?php elseif ($submitted && ($fieldStates['website'] ?? '') === 'valid'): ?>
                            <p class="field-valid-badge">✓ URL valide conservée</p>
                        <?php endif; ?>
                    </div>

                    <div class="form-group full-width <?= e(field_state_class($fieldStates, 'bio')) ?>">
                        <label for="bio">Présentation <span class="optional-tag">(optionnel, 500 caractères max.)</span></label>
                        <textarea
                            id="bio"
                            name="bio"
                            rows="3"
                            maxlength="500"
                            placeholder="Quelques mots sur votre parcours ou votre demande..."
                            aria-invalid="<?= isset($errors['bio']) ? 'true' : 'false' ?>"
                            aria-describedby="bio-counter<?= isset($errors['bio']) ? ' bio-error' : '' ?>"
                        ><?= e((string) $values['bio']) ?></textarea>
                        <div class="field-meta-row">
                            <span class="field-hint" id="bio-counter">0 / 500 caractères</span>
                            <?php if ($submitted && ($fieldStates['bio'] ?? '') === 'valid'): ?>
                                <span class="field-valid-badge">✓ Texte valide conservé</span>
                            <?php endif; ?>
                        </div>
                        <?php if (isset($errors['bio'])): ?>
                            <p class="field-error" id="bio-error" role="alert"><?= e($errors['bio']) ?></p>
                        <?php endif; ?>
                    </div>
                </div>

                <h2 class="form-section-title">3. Sécurité du compte</h2>

                <div class="form-grid">
                    <div class="form-group <?= e(field_state_class($fieldStates, 'password')) ?>">
                        <label for="password">Mot de passe <span class="required-mark">*</span></label>
                        <div class="password-wrapper">
                            <input
                                type="password"
                                id="password"
                                name="password"
                                value=""
                                maxlength="128"
                                autocomplete="new-password"
                                aria-invalid="<?= isset($errors['password']) ? 'true' : 'false' ?>"
                                <?= isset($errors['password']) ? 'aria-describedby="password-error"' : '' ?>
                            >
                            <button
                                type="button"
                                class="toggle-password"
                                data-toggle-password="password"
                                aria-pressed="false"
                            >Afficher</button>
                        </div>

                        <div class="strength-meter" aria-live="polite">
                            <div class="strength-bar-track">
                                <div class="strength-bar-fill" id="password-strength-fill"></div>
                            </div>
                            <p class="strength-label" id="password-strength-text">Robustesse : non évaluée</p>
                            <ul class="password-rules">
                                <li data-password-rule="length">10 caractères minimum</li>
                                <li data-password-rule="lower">1 lettre minuscule</li>
                                <li data-password-rule="upper">1 lettre majuscule</li>
                                <li data-password-rule="digit">1 chiffre</li>
                                <li data-password-rule="special">1 caractère spécial</li>
                                <li data-password-rule="nospace">Aucun espace</li>
                            </ul>
                        </div>

                        <?php if (isset($errors['password'])): ?>
                            <p class="field-error" id="password-error" role="alert"><?= e($errors['password']) ?></p>
                        <?php endif; ?>
                    </div>

                    <div class="form-group <?= e(field_state_class($fieldStates, 'password_confirm')) ?>">
                        <label for="password_confirm">Confirmer le mot de passe <span class="required-mark">*</span></label>
                        <div class="password-wrapper">
                            <input
                                type="password"
                                id="password_confirm"
                                name="password_confirm"
                                value=""
                                maxlength="128"
                                autocomplete="new-password"
                                aria-invalid="<?= isset($errors['password_confirm']) ? 'true' : 'false' ?>"
                                <?= isset($errors['password_confirm']) ? 'aria-describedby="password_confirm-error"' : '' ?>
                            >
                            <button
                                type="button"
                                class="toggle-password"
                                data-toggle-password="password_confirm"
                                aria-pressed="false"
                            >Afficher</button>
                        </div>
                        <p class="field-hint">Pour votre sécurité, les mots de passe ne sont jamais pré-remplis après une erreur.</p>
                        <?php if (isset($errors['password_confirm'])): ?>
                            <p class="field-error" id="password_confirm-error" role="alert"><?= e($errors['password_confirm']) ?></p>
                        <?php endif; ?>
                    </div>
                </div>

                <div class="form-group <?= e(field_state_class($fieldStates, 'accept_terms')) ?>" style="margin-top: 1.15rem;">
                    <div class="checkbox-card">
                        <input
                            type="checkbox"
                            id="accept_terms"
                            name="accept_terms"
                            value="1"
                            <?= $values['accept_terms'] === true ? 'checked' : '' ?>
                            aria-invalid="<?= isset($errors['accept_terms']) ? 'true' : 'false' ?>"
                            <?= isset($errors['accept_terms']) ? 'aria-describedby="accept_terms-error"' : '' ?>
                        >
                        <label for="accept_terms">
                            J'accepte les conditions d'utilisation et le traitement sécurisé de mes données <span class="required-mark">*</span>
                        </label>
                    </div>
                    <?php if (isset($errors['accept_terms'])): ?>
                        <p class="field-error" id="accept_terms-error" role="alert"><?= e($errors['accept_terms']) ?></p>
                    <?php elseif ($submitted && ($fieldStates['accept_terms'] ?? '') === 'valid'): ?>
                        <p class="field-valid-badge">✓ Acceptation conservée</p>
                    <?php endif; ?>
                </div>

                <div class="form-actions">
                    <span class="field-hint"><span class="required-mark">*</span> Champs obligatoires</span>
                    <button type="submit" class="btn btn-primary">Valider et créer le compte</button>
                </div>
            </form>
        <?php endif; ?>
    </section>
</main>
</body>
</html>
