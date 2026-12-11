<?php
declare(strict_types=1);

/**
 * En-têtes HTTP de sécurité de base (protection XSS, clickjacking, MIME sniffing).
 */
function sendSecurityHeaders(): void
{
    if (headers_sent()) {
        return;
    }

    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header("Content-Security-Policy: default-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none';");
}

/**
 * Démarre une session PHP sécurisée (cookies HttpOnly, SameSite=Lax, mode strict).
 */
function startSecureSession(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';

    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');

    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    session_start();
}

/**
 * Échappe systématiquement les données avant affichage HTML (protection XSS).
 */
function e(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Génère ou retourne le jeton CSRF stocké en session.
 */
function csrfToken(): string
{
    startSecureSession();

    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['csrf_token'];
}

/**
 * Vérifie la validité du jeton CSRF soumis par un formulaire.
 */
function verifyCsrfToken(?string $token): bool
{
    startSecureSession();

    if (empty($_SESSION['csrf_token']) || !is_string($token)) {
        return false;
    }

    return hash_equals($_SESSION['csrf_token'], $token);
}

/**
 * Vérifie si l'utilisateur est authentifié.
 */
function isAuthenticated(): bool
{
    startSecureSession();
    return isset($_SESSION['user_id']) && is_int($_SESSION['user_id']) && $_SESSION['user_id'] > 0;
}

/**
 * Protège une page privée : redirige automatiquement vers login.php
 * si le visiteur n'est pas connecté.
 */
function requireAuth(): void
{
    if (!isAuthenticated()) {
        header('Location: login.php?auth_required=1');
        exit;
    }
}

/**
 * Redirige un utilisateur déjà connecté vers son espace membre.
 */
function redirectIfAuthenticated(): void
{
    if (isAuthenticated()) {
        header('Location: dashboard.php');
        exit;
    }
}
