<?php
declare(strict_types=1);

const NAME_MIN_LEN = 2;
const NAME_MAX_LEN = 60;
const USERNAME_MIN_LEN = 3;
const USERNAME_MAX_LEN = 24;
const EMAIL_MAX_LEN = 190;
const WEBSITE_MAX_LEN = 255;
const BIO_MAX_LEN = 500;
const PASSWORD_MIN_LEN = 10;
const PASSWORD_MAX_LEN = 128;

/**
 * Liste blanche des pays autorisés dans le formulaire.
 *
 * @return array<string, string>
 */
function get_allowed_countries(): array
{
    return [
        'MA' => 'Maroc',
        'FR' => 'France',
        'BE' => 'Belgique',
        'CH' => 'Suisse',
        'CA' => 'Canada',
        'TN' => 'Tunisie',
        'DZ' => 'Algérie',
        'SN' => 'Sénégal',
        'CI' => 'Côte d\'Ivoire',
        'OTHER' => 'Autre pays',
    ];
}

/**
 * Lit une entrée POST via filter_input() lorsqu'on est dans une requête HTTP,
 * ou depuis un tableau explicite (pratique pour les tests unitaires).
 *
 * @param array<string, mixed>|null $source
 */
function read_post_raw(string $field, ?array $source = null): string
{
    if ($source !== null) {
        $value = $source[$field] ?? '';
        return is_scalar($value) ? (string) $value : '';
    }

    $value = filter_input(INPUT_POST, $field, FILTER_UNSAFE_RAW);
    if (!is_string($value)) {
        return '';
    }

    return $value;
}

/**
 * Nettoie une chaîne sur une seule ligne : supprime les octets nuls,
 * les retours à la ligne et les caractères de contrôle invisibles.
 */
function sanitize_single_line(string $value): string
{
    $cleaned = str_replace(["\0", "\r", "\n", "\t"], ' ', $value);
    $cleaned = preg_replace('/[\x00-\x1F\x7F]/u', '', $cleaned) ?? '';
    $cleaned = preg_replace('/\s{2,}/u', ' ', $cleaned) ?? '';

    return trim($cleaned);
}

/**
 * Nettoie un texte multi-ligne tout en conservant les retours à la ligne légitimes.
 */
function sanitize_multiline(string $value): string
{
    $normalized = str_replace(["\r\n", "\r"], "\n", $value);
    $normalized = str_replace("\0", '', $normalized);
    $cleaned = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $normalized) ?? '';

    return trim($cleaned);
}

/**
 * Retourne les valeurs par défaut du formulaire.
 *
 * @return array<string, string|bool>
 */
function get_default_form_values(): array
{
    return [
        'first_name'   => '',
        'last_name'    => '',
        'username'     => '',
        'email'        => '',
        'phone'        => '',
        'country'      => '',
        'website'      => '',
        'bio'          => '',
        'accept_terms' => false,
    ];
}

/**
 * Évalue la robustesse d'un mot de passe côté serveur à l'aide d'expressions régulières.
 *
 * @return array{score: int, label: string, level: string, missing: list<string>}
 */
function evaluate_password_strength(string $password): array
{
    $missing = [];
    $score = 0;

    if (mb_strlen($password, 'UTF-8') >= PASSWORD_MIN_LEN) {
        $score++;
    } else {
        $missing[] = 'au moins ' . PASSWORD_MIN_LEN . ' caractères';
    }

    if (preg_match('/[a-z]/', $password) === 1) {
        $score++;
    } else {
        $missing[] = 'une lettre minuscule';
    }

    if (preg_match('/[A-Z]/', $password) === 1) {
        $score++;
    } else {
        $missing[] = 'une lettre majuscule';
    }

    if (preg_match('/\d/', $password) === 1) {
        $score++;
    } else {
        $missing[] = 'un chiffre';
    }

    if (preg_match('/[^a-zA-Z0-9\s]/', $password) === 1) {
        $score++;
    } else {
        $missing[] = 'un caractère spécial';
    }

    if (mb_strlen($password, 'UTF-8') >= 14 && $score === 5) {
        $label = 'Très robuste';
        $level = 'strong';
    } elseif ($score === 5) {
        $label = 'Robuste';
        $level = 'good';
    } elseif ($score >= 3) {
        $label = 'Moyen';
        $level = 'medium';
    } else {
        $label = 'Faible';
        $level = 'weak';
    }

    return [
        'score'   => $score,
        'label'   => $label,
        'level'   => $level,
        'missing' => $missing,
    ];
}

/**
 * Valide et assainit l'ensemble du formulaire d'inscription côté serveur.
 *
 * @param array<string, mixed>|null $source Tableau source optionnel (null => filter_input(INPUT_POST, ...))
 * @return array{
 *   valid: bool,
 *   values: array<string, string|bool>,
 *   password: string,
 *   passwordStrength: array{score: int, label: string, level: string, missing: list<string>},
 *   errors: array<string, string>,
 *   fieldStates: array<string, string>
 * }
 */
function validate_registration_form(?array $source = null): array
{
    $countries = get_allowed_countries();

    $firstName = sanitize_single_line(read_post_raw('first_name', $source));
    $lastName = sanitize_single_line(read_post_raw('last_name', $source));
    $username = sanitize_single_line(read_post_raw('username', $source));
    $emailRaw = sanitize_single_line(read_post_raw('email', $source));
    $email = mb_strtolower($emailRaw, 'UTF-8');
    $phone = sanitize_single_line(read_post_raw('phone', $source));
    $country = sanitize_single_line(read_post_raw('country', $source));
    $website = sanitize_single_line(read_post_raw('website', $source));
    $bio = sanitize_multiline(read_post_raw('bio', $source));

    $acceptTermsRaw = read_post_raw('accept_terms', $source);
    $acceptTerms = filter_var($acceptTermsRaw, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) === true;

    // On ne trimme pas le mot de passe silencieusement afin de détecter les espaces interdits.
    $password = str_replace("\0", '', read_post_raw('password', $source));
    $passwordConfirm = str_replace("\0", '', read_post_raw('password_confirm', $source));

    $values = [
        'first_name'   => $firstName,
        'last_name'    => $lastName,
        'username'     => $username,
        'email'        => $email,
        'phone'        => $phone,
        'country'      => $country,
        'website'      => $website,
        'bio'          => $bio,
        'accept_terms' => $acceptTerms,
    ];

    $errors = [];

    // 1. Prénom (obligatoire, lettres Unicode, espaces, tirets et apostrophes)
    if ($firstName === '') {
        $errors['first_name'] = 'Le prénom est obligatoire.';
    } elseif (mb_strlen($firstName, 'UTF-8') < NAME_MIN_LEN || mb_strlen($firstName, 'UTF-8') > NAME_MAX_LEN) {
        $errors['first_name'] = sprintf('Le prénom doit contenir entre %d et %d caractères.', NAME_MIN_LEN, NAME_MAX_LEN);
    } elseif (preg_match('/^[\p{L}\p{M}]+(?:[\s\'-][\p{L}\p{M}]+)*$/u', $firstName) !== 1) {
        $errors['first_name'] = 'Le prénom ne peut contenir que des lettres, espaces, tirets ou apostrophes.';
    }

    // 2. Nom (obligatoire)
    if ($lastName === '') {
        $errors['last_name'] = 'Le nom est obligatoire.';
    } elseif (mb_strlen($lastName, 'UTF-8') < NAME_MIN_LEN || mb_strlen($lastName, 'UTF-8') > NAME_MAX_LEN) {
        $errors['last_name'] = sprintf('Le nom doit contenir entre %d et %d caractères.', NAME_MIN_LEN, NAME_MAX_LEN);
    } elseif (preg_match('/^[\p{L}\p{M}]+(?:[\s\'-][\p{L}\p{M}]+)*$/u', $lastName) !== 1) {
        $errors['last_name'] = 'Le nom ne peut contenir que des lettres, espaces, tirets ou apostrophes.';
    }

    // 3. Nom d'utilisateur (obligatoire, alphanumérique + _ et -)
    if ($username === '') {
        $errors['username'] = 'Le nom d\'utilisateur est obligatoire.';
    } elseif (preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{2,23}$/', $username) !== 1) {
        $errors['username'] = sprintf(
            'Le nom d\'utilisateur doit commencer par une lettre et contenir %d à %d caractères (lettres, chiffres, _ ou -).',
            USERNAME_MIN_LEN,
            USERNAME_MAX_LEN
        );
    }

    // 4. Adresse e-mail (obligatoire, filter_var FILTER_VALIDATE_EMAIL)
    if ($email === '') {
        $errors['email'] = 'L\'adresse e-mail est obligatoire.';
    } elseif (mb_strlen($email, 'UTF-8') > EMAIL_MAX_LEN) {
        $errors['email'] = sprintf('L\'adresse e-mail ne doit pas dépasser %d caractères.', EMAIL_MAX_LEN);
    } elseif (filter_var($email, FILTER_VALIDATE_EMAIL) === false || preg_match('/\s/', $email) === 1) {
        $errors['email'] = 'Le format de l\'adresse e-mail est invalide (ex. nom@domaine.com).';
    }

    // 5. Téléphone (obligatoire, regex + comptage exact des chiffres)
    $phoneDigits = preg_replace('/\D/', '', $phone) ?? '';
    if ($phone === '') {
        $errors['phone'] = 'Le numéro de téléphone est obligatoire.';
    } elseif (
        preg_match('/^\+?[0-9][0-9\s.-]{6,22}[0-9]$/', $phone) !== 1
        || strlen($phoneDigits) < 8
        || strlen($phoneDigits) > 15
    ) {
        $errors['phone'] = 'Le numéro de téléphone est invalide (8 à 15 chiffres, ex. +212 6 12 34 56 78).';
    }

    // 6. Pays (obligatoire, liste blanche stricte)
    if ($country === '') {
        $errors['country'] = 'Veuillez sélectionner votre pays.';
    } elseif (!array_key_exists($country, $countries)) {
        $errors['country'] = 'Le pays sélectionné est invalide.';
        $values['country'] = '';
    }

    // 7. Site web (optionnel, filter_var FILTER_VALIDATE_URL + schéma http/https contre XSS javascript:)
    if ($website !== '') {
        if (mb_strlen($website, 'UTF-8') > WEBSITE_MAX_LEN) {
            $errors['website'] = sprintf('L\'URL ne doit pas dépasser %d caractères.', WEBSITE_MAX_LEN);
        } elseif (filter_var($website, FILTER_VALIDATE_URL) === false) {
            $errors['website'] = 'L\'adresse du site web doit être une URL valide (ex. https://exemple.com).';
        } else {
            $scheme = strtolower((string) parse_url($website, PHP_URL_SCHEME));
            $host = (string) parse_url($website, PHP_URL_HOST);
            if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
                $errors['website'] = 'Seules les URL HTTP et HTTPS avec un nom de domaine valide sont autorisées.';
            }
        }
    }

    // 8. Biographie (optionnelle, longueur bornée)
    if ($bio !== '' && mb_strlen($bio, 'UTF-8') > BIO_MAX_LEN) {
        $errors['bio'] = sprintf('La biographie ne doit pas dépasser %d caractères.', BIO_MAX_LEN);
    }

    // 9. Mot de passe (obligatoire + robustesse stricte)
    $passwordStrength = evaluate_password_strength($password);
    if ($password === '') {
        $errors['password'] = 'Le mot de passe est obligatoire.';
    } elseif (mb_strlen($password, 'UTF-8') > PASSWORD_MAX_LEN) {
        $errors['password'] = sprintf('Le mot de passe ne doit pas dépasser %d caractères.', PASSWORD_MAX_LEN);
    } elseif (preg_match('/\s/', $password) === 1) {
        $errors['password'] = 'Le mot de passe ne doit contenir aucun espace ni saut de ligne.';
    } elseif ($passwordStrength['missing'] !== []) {
        $errors['password'] = 'Mot de passe trop faible : il doit contenir ' . implode(', ', $passwordStrength['missing']) . '.';
    } else {
        $lowerPassword = mb_strtolower($password, 'UTF-8');
        $emailLocalPart = $email !== '' ? (string) strtok($email, '@') : '';
        if ($username !== '' && str_contains($lowerPassword, mb_strtolower($username, 'UTF-8'))) {
            $errors['password'] = 'Pour votre sécurité, le mot de passe ne doit pas contenir votre nom d\'utilisateur.';
        } elseif ($emailLocalPart !== '' && mb_strlen($emailLocalPart, 'UTF-8') >= 3 && str_contains($lowerPassword, $emailLocalPart)) {
            $errors['password'] = 'Pour votre sécurité, le mot de passe ne doit pas contenir votre adresse e-mail.';
        }
    }

    // 10. Confirmation du mot de passe
    if ($passwordConfirm === '') {
        $errors['password_confirm'] = 'Veuillez confirmer votre mot de passe.';
    } elseif ($password !== '' && !hash_equals($password, $passwordConfirm)) {
        $errors['password_confirm'] = 'La confirmation ne correspond pas au mot de passe saisi.';
    }

    // 11. Acceptation des conditions (obligatoire)
    if (!$acceptTerms) {
        $errors['accept_terms'] = 'Vous devez accepter la politique de confidentialité et les conditions d\'utilisation.';
    }

    $allFields = [
        'first_name',
        'last_name',
        'username',
        'email',
        'phone',
        'country',
        'website',
        'bio',
        'password',
        'password_confirm',
        'accept_terms',
    ];

    $fieldStates = [];
    foreach ($allFields as $fieldName) {
        if (isset($errors[$fieldName])) {
            $fieldStates[$fieldName] = 'invalid';
        } elseif (in_array($fieldName, ['password', 'password_confirm'], true)) {
            // Les champs de mot de passe ne sont jamais pré-remplis après erreur.
            $fieldStates[$fieldName] = 'neutral';
        } elseif (in_array($fieldName, ['website', 'bio'], true) && $values[$fieldName] === '') {
            $fieldStates[$fieldName] = 'neutral';
        } else {
            $fieldStates[$fieldName] = 'valid';
        }
    }

    return [
        'valid'            => $errors === [],
        'values'           => $values,
        'password'         => $password,
        'passwordStrength' => $passwordStrength,
        'errors'           => $errors,
        'fieldStates'      => $fieldStates,
    ];
}
