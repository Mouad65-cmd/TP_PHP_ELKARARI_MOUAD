<?php
declare(strict_types=1);

/**
 * Démarre une session avec des paramètres de cookie sécurisés.
 */
function init_secure_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';

    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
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
 * Vérifie la validité du jeton CSRF soumis en POST.
 */
function verify_csrf_token(?string $submittedToken): bool
{
    init_secure_session();

    if (empty($_SESSION['csrf_token']) || !is_string($submittedToken)) {
        return false;
    }

    return hash_equals($_SESSION['csrf_token'], $submittedToken);
}

/**
 * Enregistre un message flash en session (pattern PRG).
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

    return $flash;
}

/**
 * Valide et normalise les données saisies pour un produit.
 *
 * @return array{data: array{nom: string, categorie: string, prix: float, quantite: int, description: string}, errors: list<string>}
 */
function validate_produit_input(array $input): array
{
    $nom = trim((string) ($input['nom'] ?? ''));
    $categorie = trim((string) ($input['categorie'] ?? ''));
    $prixRaw = str_replace(',', '.', trim((string) ($input['prix'] ?? '')));
    $quantiteRaw = trim((string) ($input['quantite'] ?? ''));
    $description = trim((string) ($input['description'] ?? ''));

    $errors = [];

    if ($nom === '') {
        $errors[] = 'Le nom du produit est obligatoire.';
    } elseif (mb_strlen($nom) > 120) {
        $errors[] = 'Le nom ne doit pas dépasser 120 caractères.';
    }

    if ($categorie === '') {
        $errors[] = 'La catégorie est obligatoire.';
    } elseif (mb_strlen($categorie) > 80) {
        $errors[] = 'La catégorie ne doit pas dépasser 80 caractères.';
    }

    $prix = 0.0;
    if ($prixRaw === '' || !is_numeric($prixRaw) || (float) $prixRaw < 0) {
        $errors[] = 'Le prix doit être un nombre positif ou nul.';
    } else {
        $prix = round((float) $prixRaw, 2);
    }

    $quantite = 0;
    if ($quantiteRaw === '' || filter_var($quantiteRaw, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]) === false) {
        $errors[] = 'La quantité doit être un entier positif ou nul.';
    } else {
        $quantite = (int) $quantiteRaw;
    }

    if (mb_strlen($description) > 2000) {
        $errors[] = 'La description ne doit pas dépasser 2000 caractères.';
    }

    return [
        'data' => [
            'nom'         => $nom,
            'categorie'   => $categorie,
            'prix'        => $prix,
            'quantite'    => $quantite,
            'description' => $description,
        ],
        'errors' => $errors,
    ];
}

/**
 * Échappe les jokers LIKE (% et _) dans un terme de recherche utilisateur.
 */
function escape_like(string $term): string
{
    return str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $term);
}
