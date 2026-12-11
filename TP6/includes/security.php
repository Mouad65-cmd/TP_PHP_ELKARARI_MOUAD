<?php
declare(strict_types=1);

/**
 * Envoie les en-têtes HTTP de sécurité (protection XSS, clickjacking, MIME sniffing).
 */
function send_security_headers(): void
{
    if (headers_sent()) {
        return;
    }

    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
    header(
        "Content-Security-Policy: default-src 'self'; "
        . "script-src 'self'; "
        . "style-src 'self'; "
        . "img-src 'self'; "
        . "form-action 'self'; "
        . "frame-ancestors 'none'; "
        . "base-uri 'self';"
    );
}

/**
 * Démarre une session PHP avec des paramètres de cookie durcis.
 */
function init_secure_session(): void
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
 * Échappe systématiquement toute donnée avant affichage HTML (protection XSS).
 */
function e(mixed $value): string
{
    return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Génère ou retourne le jeton CSRF de la session courante.
 */
function csrf_token(): string
{
    init_secure_session();

    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['csrf_token'];
}

/**
 * Retourne un champ HTML caché contenant le jeton CSRF.
 */
function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

/**
 * Vérifie la validité du jeton CSRF soumis en POST en temps constant.
 */
function verify_csrf_token(?string $submittedToken): bool
{
    init_secure_session();

    if (empty($_SESSION['csrf_token']) || !is_string($submittedToken) || $submittedToken === '') {
        return false;
    }

    return hash_equals($_SESSION['csrf_token'], $submittedToken);
}

/**
 * Enregistre un message flash en session (pattern Post-Redirect-Get).
 */
function set_flash(string $type, string $message): void
{
    init_secure_session();
    $_SESSION['flash'] = [
        'type'    => $type,
        'message' => $message,
    ];
}

/**
 * Récupère et supprime le message flash en session.
 *
 * @return array{type: string, message: string}|null
 */
function get_flash(): ?array
{
    init_secure_session();

    if (empty($_SESSION['flash']) || !is_array($_SESSION['flash'])) {
        return null;
    }

    $flash = $_SESSION['flash'];
    unset($_SESSION['flash']);

    return [
        'type'    => (string) ($flash['type'] ?? 'info'),
        'message' => (string) ($flash['message'] ?? ''),
    ];
}

/**
 * Formate une taille en octets de façon lisible.
 */
function format_bytes(int $bytes): string
{
    if ($bytes < 1024) {
        return $bytes . ' o';
    }

    if ($bytes < 1024 * 1024) {
        return number_format($bytes / 1024, 1, ',', ' ') . ' Ko';
    }

    return number_format($bytes / (1024 * 1024), 2, ',', ' ') . ' Mo';
}

/**
 * Nettoie un nom de fichier pour l'en-tête Content-Disposition (anti injection d'en-tête).
 */
function sanitize_header_filename(string $filename): string
{
    $base = basename(str_replace('\\', '/', $filename));
    $clean = preg_replace('/[\x00-\x1F\x7F"\\\\\/]+/', '_', $base) ?? 'fichier';
    $clean = trim($clean, ". \t");

    return $clean !== '' ? $clean : 'fichier';
}
