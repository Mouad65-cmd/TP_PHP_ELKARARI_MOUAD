<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/security.php';

sendSecurityHeaders();
startSecureSession();
requireAuth();

$user = [
    'id'         => (int) $_SESSION['user_id'],
    'username'   => (string) ($_SESSION['username'] ?? ''),
    'full_name'  => (string) ($_SESSION['full_name'] ?? ''),
    'email'      => (string) ($_SESSION['email'] ?? ''),
    'role'       => (string) ($_SESSION['role'] ?? 'Membre'),
    'created_at' => null,
];

$dbWarning = '';

try {
    $pdo = getPDO();
    $stmt = $pdo->prepare(
        'SELECT id, username, email, full_name, role, created_at
         FROM users
         WHERE id = :id
         LIMIT 1'
    );
    $stmt->execute([':id' => $user['id']]);
    $freshUser = $stmt->fetch();

    if (!$freshUser) {
        $_SESSION = [];
        session_unset();
        session_destroy();
        header('Location: login.php?auth_required=1');
        exit;
    }

    $user = $freshUser;
} catch (PDOException $ex) {
    error_log('Dashboard DB error: ' . $ex->getMessage());
    $dbWarning = 'Affichage des données de session (base de données temporairement inaccessible).';
}

$displayName = $user['full_name'] !== '' ? $user['full_name'] : $user['username'];
$initials = mb_strtoupper(mb_substr($displayName, 0, 2));
$loginTime = (string) ($_SESSION['login_time'] ?? 'Session active');
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Espace Membre — <?= e($displayName) ?></title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <main class="dashboard-container">
        <section class="card card-wide">
            <header class="dashboard-header">
                <div class="user-identity">
                    <div class="avatar" aria-hidden="true"><?= e($initials) ?></div>
                    <div>
                        <span class="badge">Espace membre privé</span>
                        <h1>Bonjour, <?= e($displayName) ?></h1>
                        <p class="subtitle">Connecté en tant que <strong><?= e($user['role']) ?></strong></p>
                    </div>
                </div>

                <form method="post" action="logout.php">
                    <input type="hidden" name="csrf_token" value="<?= e(csrfToken()) ?>">
                    <button type="submit" class="btn btn-danger">Se déconnecter</button>
                </form>
            </header>

            <?php if ($dbWarning !== ''): ?>
                <div class="alert alert-info" role="status">
                    <?= e($dbWarning) ?>
                </div>
            <?php endif; ?>

            <section class="profile-grid" aria-label="Informations du profil">
                <article class="info-tile">
                    <span class="info-label">Nom complet</span>
                    <strong class="info-value"><?= e($user['full_name']) ?></strong>
                </article>

                <article class="info-tile">
                    <span class="info-label">Identifiant</span>
                    <strong class="info-value">@<?= e($user['username']) ?></strong>
                </article>

                <article class="info-tile">
                    <span class="info-label">Adresse e-mail</span>
                    <strong class="info-value"><?= e($user['email']) ?></strong>
                </article>

                <article class="info-tile">
                    <span class="info-label">Rôle</span>
                    <strong class="info-value"><?= e($user['role']) ?></strong>
                </article>

                <article class="info-tile">
                    <span class="info-label">Connexion actuelle</span>
                    <strong class="info-value"><?= e($loginTime) ?></strong>
                </article>

                <article class="info-tile">
                    <span class="info-label">Membre depuis</span>
                    <strong class="info-value">
                        <?= $user['created_at'] ? e(date('d/m/Y', strtotime((string) $user['created_at']))) : '—' ?>
                    </strong>
                </article>
            </section>
        </section>
    </main>
</body>
</html>
