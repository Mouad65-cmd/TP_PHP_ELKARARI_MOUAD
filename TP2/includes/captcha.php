<?php
declare(strict_types=1);

require_once __DIR__ . '/security.php';

const CAPTCHA_MODE_ALNUM = 'alnum';
const CAPTCHA_MODE_MATH = 'math';
const CAPTCHA_TTL_SECONDS = 300; // 5 minutes

/**
 * Génère un nouveau défi CAPTCHA (alphanumérique ou arithmétique) et le stocke en $_SESSION.
 *
 * @return array{mode: string, display: string, answer: string, created_at: int}
 */
function generate_captcha(?string $mode = null): array
{
    start_secure_session();

    $allowedModes = [CAPTCHA_MODE_ALNUM, CAPTCHA_MODE_MATH];
    if ($mode === null || !in_array($mode, $allowedModes, true)) {
        $mode = $allowedModes[random_int(0, count($allowedModes) - 1)];
    }

    if ($mode === CAPTCHA_MODE_MATH) {
        $challenge = build_math_challenge();
    } else {
        $challenge = build_alnum_challenge();
    }

    $_SESSION['captcha'] = [
        'mode'       => $mode,
        'display'    => $challenge['display'],
        'answer'     => $challenge['answer'],
        'created_at' => time(),
    ];

    return $_SESSION['captcha'];
}

/**
 * Retourne le défi CAPTCHA courant ou en génère un nouveau s'il est absent ou expiré.
 *
 * @return array{mode: string, display: string, answer: string, created_at: int}
 */
function get_captcha(?string $preferredMode = null): array
{
    start_secure_session();

    $current = $_SESSION['captcha'] ?? null;
    $isExpired = !is_array($current)
        || empty($current['answer'])
        || empty($current['display'])
        || (time() - (int) ($current['created_at'] ?? 0)) > CAPTCHA_TTL_SECONDS;

    if ($isExpired || ($preferredMode !== null && ($current['mode'] ?? '') !== $preferredMode)) {
        return generate_captcha($preferredMode);
    }

    return $current;
}

/**
 * Vérifie strictement la réponse utilisateur avant traitement du formulaire.
 * Renouvelle systématiquement le CAPTCHA en cas d'échec (et après vérification) pour éviter toute réutilisation.
 */
function verify_captcha(string $userInput): bool
{
    start_secure_session();

    $current = $_SESSION['captcha'] ?? null;
    if (!is_array($current) || empty($current['answer']) || empty($current['mode'])) {
        generate_captcha();
        return false;
    }

    $mode = (string) $current['mode'];
    $expected = (string) $current['answer'];
    $createdAt = (int) ($current['created_at'] ?? 0);

    // Expiré -> échec + renouvellement
    if ((time() - $createdAt) > CAPTCHA_TTL_SECONDS) {
        generate_captcha($mode);
        return false;
    }

    $normalizedInput = trim($userInput);

    // Vérification stricte : sensibilité à la casse en alphanumérique, résultat exact en calcul
    $isValid = $normalizedInput !== '' && hash_equals($expected, $normalizedInput);

    // Renouvellement systématique après tentative (succès ou échec)
    generate_captcha($mode);

    return $isValid;
}

/**
 * Construit un code alphanumérique aléatoire sensible à la casse.
 *
 * @return array{display: string, answer: string}
 */
function build_alnum_challenge(int $length = 6): array
{
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
    $maxIndex = strlen($alphabet) - 1;
    $code = '';

    for ($i = 0; $i < $length; $i++) {
        $code .= $alphabet[random_int(0, $maxIndex)];
    }

    return [
        'display' => $code,
        'answer'  => $code,
    ];
}

/**
 * Construit un calcul arithmétique aléatoire simple (+, -, *).
 *
 * @return array{display: string, answer: string}
 */
function build_math_challenge(): array
{
    $operators = ['+', '-', '*'];
    $op = $operators[random_int(0, count($operators) - 1)];

    switch ($op) {
        case '+':
            $a = random_int(2, 25);
            $b = random_int(2, 25);
            $result = $a + $b;
            break;
        case '-':
            $a = random_int(10, 35);
            $b = random_int(1, $a - 1); // garantit un résultat positif
            $result = $a - $b;
            break;
        default: // '*'
            $a = random_int(2, 9);
            $b = random_int(2, 9);
            $result = $a * $b;
            break;
    }

    return [
        'display' => sprintf('%d %s %d = ?', $a, $op, $b),
        'answer'  => (string) $result,
    ];
}
