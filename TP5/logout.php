<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/security.php';

sendSecurityHeaders();
startSecureSession();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: dashboard.php');
    exit;
}

$csrf = $_POST['csrf_token'] ?? null;
if (!verifyCsrfToken(is_string($csrf) ? $csrf : null)) {
    header('Location: dashboard.php');
    exit;
}

// Nettoyage complet des variables de session
$_SESSION = [];
session_unset();

// Suppression du cookie de session côté navigateur
if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(
        session_name(),
        '',
        [
            'expires'  => time() - 42000,
            'path'     => $params['path'],
            'domain'   => $params['domain'],
            'secure'   => (bool) $params['secure'],
            'httponly' => (bool) $params['httponly'],
            'samesite' => $params['samesite'] ?? 'Lax',
        ]
    );
}

// Destruction de la session sur le serveur
session_destroy();

header('Location: login.php?logged_out=1');
exit;
