<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/security.php';

sendSecurityHeaders();
startSecureSession();
redirectIfAuthenticated();

$errors = [];
$username = '';
$email = '';
$fullName = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf_token'] ?? null;
    $username = trim((string) ($_POST['username'] ?? ''));
    $email = trim((string) ($_POST['email'] ?? ''));
    $fullName = trim((string) ($_POST['full_name'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $passwordConfirm = (string) ($_POST['password_confirm'] ?? '');

    if (!verifyCsrfToken(is_string($csrf) ? $csrf : null)) {
        $errors[] = 'Jeton de sécurité invalide. Veuillez réessayer.';
    }

    if ($username === '' || !preg_match('/^[a-zA-Z0-9_-]{3,30}$/', $username)) {
        $errors[] = 'L\'identifiant doit contenir entre 3 et 30 caractères (lettres, chiffres, _ ou -).';
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Veuillez saisir une adresse e-mail valide.';
    }

    if ($fullName === '' || mb_strlen($fullName) < 2 || mb_strlen($fullName) > 100) {
        $errors[] = 'Le nom complet doit contenir entre 2 et 100 caractères.';
    }

    if (strlen($password) < 8) {
        $errors[] = 'Le mot de passe doit contenir au moins 8 caractères.';
    } elseif ($password !== $passwordConfirm) {
        $errors[] = 'Les deux mots de passe ne correspondent pas.';
    }

    if (empty($errors)) {
        try {
            $pdo = getPDO();

            $checkStmt = $pdo->prepare(
                'SELECT id FROM users WHERE username = :username OR email = :email LIMIT 1'
            );
            $checkStmt->execute([
                ':username' => $username,
                ':email'    => $email,
            ]);

            if ($checkStmt->fetch()) {
                $errors[] = 'Cet identifiant ou cette adresse e-mail est déjà utilisé.';
            } else {
                $passwordHash = password_hash($password, PASSWORD_DEFAULT);

                $insertStmt = $pdo->prepare(
                    'INSERT INTO users (username, email, full_name, role, password_hash)
                     VALUES (:username, :email, :full_name, :role, :password_hash)'
                );
                $insertStmt->execute([
                    ':username'      => $username,
                    ':email'         => $email,
                    ':full_name'     => $fullName,
                    ':role'          => 'Membre',
                    ':password_hash' => $passwordHash,
                ]);

                header('Location: login.php?registered=1');
                exit;
            }
        } catch (PDOException $ex) {
            error_log('Register DB error: ' . $ex->getMessage());
            $errors[] = 'Erreur lors de l\'enregistrement. Vérifiez la connexion à la base de données.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Inscription — Espace Membre (TP 05)</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <main class="auth-container">
        <section class="card">
            <header class="card-header">
                <span class="badge">TP 05 · Session PHP</span>
                <h1>Créer un compte</h1>
                <p>Inscrivez-vous pour accéder à l'espace membre privé.</p>
            </header>

            <?php if (!empty($errors)): ?>
                <div class="alert alert-error" role="alert">
                    <ul>
                        <?php foreach ($errors as $error): ?>
                            <li><?= e($error) ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            <?php endif; ?>

            <form method="post" action="register.php" novalidate>
                <input type="hidden" name="csrf_token" value="<?= e(csrfToken()) ?>">

                <div class="form-group">
                    <label for="full_name">Nom complet</label>
                    <input
                        type="text"
                        id="full_name"
                        name="full_name"
                        value="<?= e($fullName) ?>"
                        placeholder="ex. Mouad El Karari"
                        autocomplete="name"
                        required
                    >
                </div>

                <div class="form-group">
                    <label for="username">Identifiant</label>
                    <input
                        type="text"
                        id="username"
                        name="username"
                        value="<?= e($username) ?>"
                        placeholder="ex. mouad_el"
                        autocomplete="username"
                        required
                    >
                </div>

                <div class="form-group">
                    <label for="email">Adresse e-mail</label>
                    <input
                        type="email"
                        id="email"
                        name="email"
                        value="<?= e($email) ?>"
                        placeholder="ex. mouad@example.com"
                        autocomplete="email"
                        required
                    >
                </div>

                <div class="form-group">
                    <label for="password">Mot de passe (8 caractères min.)</label>
                    <input
                        type="password"
                        id="password"
                        name="password"
                        autocomplete="new-password"
                        required
                    >
                </div>

                <div class="form-group">
                    <label for="password_confirm">Confirmer le mot de passe</label>
                    <input
                        type="password"
                        id="password_confirm"
                        name="password_confirm"
                        autocomplete="new-password"
                        required
                    >
                </div>

                <button type="submit" class="btn btn-primary btn-block">S'inscrire</button>
            </form>

            <footer class="card-footer">
                <p>Déjà inscrit ? <a href="login.php">Se connecter</a></p>
            </footer>
        </section>
    </main>
</body>
</html>
