<?php
declare(strict_types=1);

const CHAT_PSEUDO_MIN_LEN = 2;
const CHAT_PSEUDO_MAX_LEN = 30;
const CHAT_MESSAGE_MAX_LEN = 500;
const CHAT_DEFAULT_LIMIT = 30;
const CHAT_ALLOWED_LIMITS = [15, 30, 50, 100];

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
    header(
        "Content-Security-Policy: default-src 'self'; "
        . "script-src 'self'; "
        . "style-src 'self'; "
        . "img-src 'self' data:; "
        . "connect-src 'self'; "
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
 * Vérifie la validité du jeton CSRF soumis en POST ou via en-tête HTTP.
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

    if (!isset($flash['type'], $flash['message'])) {
        return null;
    }

    return [
        'type'    => (string) $flash['type'],
        'message' => (string) $flash['message'],
    ];
}

/**
 * Supprime les caractères de contrôle dangereux et normalise les sauts de ligne.
 */
function sanitize_control_chars(string $value, bool $allowNewlines = false): string
{
    $normalized = str_replace(["\r\n", "\r"], "\n", $value);

    if ($allowNewlines) {
        $cleaned = preg_replace('/[\x00-\x09\x0B\x0C\x0E-\x1F\x7F]/u', '', $normalized);
    } else {
        $cleaned = preg_replace('/[\x00-\x1F\x7F]/u', ' ', $normalized);
        $cleaned = preg_replace('/\s+/u', ' ', (string) $cleaned);
    }

    return trim((string) $cleaned);
}

/**
 * Valide et normalise un pseudonyme utilisateur.
 *
 * @return array{valid: bool, value: string, error: ?string}
 */
function validate_pseudo(mixed $rawPseudo): array
{
    $pseudo = sanitize_control_chars((string) ($rawPseudo ?? ''), false);
    $len = mb_strlen($pseudo, 'UTF-8');

    if ($pseudo === '') {
        return [
            'valid' => false,
            'value' => $pseudo,
            'error' => 'Veuillez saisir un pseudonyme avant de rejoindre le salon.',
        ];
    }

    if ($len < CHAT_PSEUDO_MIN_LEN || $len > CHAT_PSEUDO_MAX_LEN) {
        return [
            'valid' => false,
            'value' => $pseudo,
            'error' => sprintf(
                'Le pseudonyme doit contenir entre %d et %d caractères.',
                CHAT_PSEUDO_MIN_LEN,
                CHAT_PSEUDO_MAX_LEN
            ),
        ];
    }

    if (preg_match('/^[\p{L}\p{N}_\-. ]+$/u', $pseudo) !== 1 || preg_match('/[\p{L}\p{N}]/u', $pseudo) !== 1) {
        return [
            'valid' => false,
            'value' => $pseudo,
            'error' => 'Le pseudonyme ne peut contenir que des lettres, chiffres, espaces, tirets, points ou underscores.',
        ];
    }

    return [
        'valid' => true,
        'value' => $pseudo,
        'error' => null,
    ];
}

/**
 * Valide et normalise le contenu d'un message de chat.
 *
 * @return array{valid: bool, value: string, error: ?string}
 */
function validate_chat_message(mixed $rawMessage): array
{
    $message = sanitize_control_chars((string) ($rawMessage ?? ''), true);
    // Limite à 2 retours à la ligne consécutifs pour préserver la lisibilité
    $message = (string) preg_replace("/\n{3,}/", "\n\n", $message);
    $len = mb_strlen($message, 'UTF-8');

    if ($message === '') {
        return [
            'valid' => false,
            'value' => $message,
            'error' => 'Le message ne peut pas être vide.',
        ];
    }

    if ($len > CHAT_MESSAGE_MAX_LEN) {
        return [
            'valid' => false,
            'value' => $message,
            'error' => sprintf(
                'Le message ne doit pas dépasser %d caractères (%d saisis).',
                CHAT_MESSAGE_MAX_LEN,
                $len
            ),
        ];
    }

    return [
        'valid' => true,
        'value' => $message,
        'error' => null,
    ];
}

/**
 * Valide le nombre N de messages récents à afficher via une liste blanche stricte.
 */
function validate_message_limit(mixed $rawLimit): int
{
    $limit = filter_var($rawLimit, FILTER_VALIDATE_INT);
    if ($limit !== false && in_array($limit, CHAT_ALLOWED_LIMITS, true)) {
        return $limit;
    }

    return CHAT_DEFAULT_LIMIT;
}

/**
 * Retourne le pseudonyme actif en session, ou null s'il n'est pas encore défini.
 */
function get_current_pseudo(): ?string
{
    init_secure_session();
    $pseudo = $_SESSION['chat_pseudo'] ?? null;

    if (!is_string($pseudo) || $pseudo === '') {
        return null;
    }

    return $pseudo;
}

/**
 * Enregistre le pseudonyme validé en session en régénérant l'identifiant de session.
 */
function set_current_pseudo(string $pseudo): void
{
    init_secure_session();
    session_regenerate_id(true);
    $_SESSION['chat_pseudo'] = $pseudo;
}

/**
 * Efface le pseudonyme courant de la session pour permettre d'en choisir un autre.
 */
function clear_current_pseudo(): void
{
    init_secure_session();
    unset($_SESSION['chat_pseudo']);
}

/**
 * Limiteur de débit simple par session (anti-flood).
 */
function check_rate_limit(int $maxMessages = 10, int $windowSeconds = 15): bool
{
    init_secure_session();

    $now = time();
    $timestamps = $_SESSION['chat_rate_limit'] ?? [];
    if (!is_array($timestamps)) {
        $timestamps = [];
    }

    $recent = array_values(array_filter(
        $timestamps,
        static fn (mixed $ts): bool => is_int($ts) && ($now - $ts) < $windowSeconds
    ));

    if (count($recent) >= $maxMessages) {
        $_SESSION['chat_rate_limit'] = $recent;
        return false;
    }

    $recent[] = $now;
    $_SESSION['chat_rate_limit'] = $recent;

    return true;
}

/**
 * Formate un horodatage SQL de façon lisible.
 */
function format_chat_timestamp(string $sqlDatetime): string
{
    try {
        $dt = new DateTimeImmutable($sqlDatetime);
        return $dt->format('d/m/Y H:i:s');
    } catch (Throwable) {
        return $sqlDatetime;
    }
}

/**
 * Retourne une classe d'avatar déterministe (0..5) à partir du pseudonyme.
 */
function pseudo_avatar_index(string $pseudo): int
{
    return (int) (abs(crc32(mb_strtolower($pseudo, 'UTF-8'))) % 6);
}
