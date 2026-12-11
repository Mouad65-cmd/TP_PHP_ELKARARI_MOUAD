<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/security.php';

sendSecurityHeaders();
startSecureSession();
redirectIfAuthenticated();

$errors = [];
$identifier = '';
$infoMessage = '';

if (isset($_GET['auth_required'])) {
    $infoMessage = 'Veuillez vous connecter pour accéder à l\'espace membre privé.';
} elseif (isset($_GET['logged_out'])) {
    $infoMessage = 'Vous avez été déconnecté avec succès. Votre session a été détruite.';
} elseif (isset($_GET['registered'])) {
    $infoMessage = 'Compte créé avec succès ! Vous pouvez maintenant vous connecter.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf_token'] ?? null;
    $identifier = trim((string) ($_POST['identifier'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if (!verifyCsrfToken(is_string($csrf) ? $csrf : null)) {
        $errors[] = 'Jeton de sécurité invalide. Veuillez réessayer.';
    }

    if ($identifier === '' || $password === '') {
        $errors[] = 'Veuillez saisir votre identifiant (ou e-mail) et votre mot de passe.';
    }

    if (empty($errors)) {
        try {
            $pdo = getPDO();
            $stmt = $pdo->prepare(
                'SELECT id, username, email, full_name, role, password_hash
                 FROM users
                 WHERE username = :username OR email = :email
                 LIMIT 1'
            );
            $stmt->execute([
                ':username' => $identifier,
                ':email'    => $identifier,
            ]);
            $user = $stmt->fetch();

            if ($user && password_verify($password, $user['password_hash'])) {
                // Régénération de l'ID de session contre la fixation de session
                session_regenerate_id(true);

                $_SESSION['user_id']    = (int) $user['id'];
                $_SESSION['username']   = (string) $user['username'];
                $_SESSION['full_name']  = (string) $user['full_name'];
                $_SESSION['email']      = (string) $user['email'];
                $_SESSION['role']       = (string) $user['role'];
                $_SESSION['login_time'] = date('d/m/Y à H:i:s');

                header('Location: dashboard.php');
                exit;
            }

            $errors[] = 'Identifiant ou mot de passe incorrect.';
        } catch (PDOException $ex) {
            error_log('Login DB error: ' . $ex->getMessage());
            $errors[] = 'Impossible de joindre la base de données. Vérifiez que MySQL est démarré et que sql/database.sql a été importé.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Connexion — Espace Membre (TP 05)</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <main class="auth-container">
        <section class="card">
            <header class="card-header">
                <span class="badge">TP 05 · Session PHP</span>
                <h1>Connexion</h1>
                <p>Accédez à votre espace membre privé et sécurisé.</p>
            </header>

            <?php if ($infoMessage !== ''): ?>
                <div class="alert alert-info" role="status">
                    <?= e($infoMessage) ?>
                </div>
            <?php endif; ?>

            <?php if (!empty($errors)): ?>
                <div class="alert alert-error" role="alert">
                    <ul>
                        <?php foreach ($errors as $error): ?>
                            <li><?= e($error) ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            <?php endif; ?>

            <form method="post" action="login.php" novalidate>
                <input type="hidden" name="csrf_token" value="<?= e(csrfToken()) ?>">

                <div class="form-group">
                    <label for="identifier">Identifiant ou adresse e-mail</label>
                    <input
                        type="text"
                        id="identifier"
                        name="identifier"
                        value="<?= e($identifier) ?>"
                        placeholder="ex. mouad ou mouad@example.com"
                        autocomplete="username"
                        required
                    >
                </div>

                <div class="form-group">
                    <label for="password">Mot de passe</label>
                    <input
                        type="password"
                        id="password"
                        name="password"
                        placeholder="Votre mot de passe"
                        autocomplete="current-password"
                        required
                    >
                </div>

                <button type="submit" class="btn btn-primary btn-block">Se connecter</button>
            </form>

            <footer class="card-footer">
                <p>Pas encore de compte ? <a href="register.php">Créer un compte</a></p>
            </footer>
        </section>
    </main>
</body>
</html>
