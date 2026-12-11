<?php
declare(strict_types=1);

require_once __DIR__ . '/upload_config.php';
require_once __DIR__ . '/security.php';

/**
 * Retourne un message explicite correspondant au code d'erreur PHP d'envoi de fichier.
 */
function upload_error_message(int $errorCode): string
{
    return match ($errorCode) {
        UPLOAD_ERR_OK         => 'Fichier reçu sans erreur.',
        UPLOAD_ERR_INI_SIZE   => 'Code UPLOAD_ERR_INI_SIZE (1) : le fichier dépasse la taille maximale autorisée par le serveur (upload_max_filesize).',
        UPLOAD_ERR_FORM_SIZE  => 'Code UPLOAD_ERR_FORM_SIZE (2) : le fichier dépasse la taille maximale autorisée par le formulaire (5 Mo).',
        UPLOAD_ERR_PARTIAL    => 'Code UPLOAD_ERR_PARTIAL (3) : le fichier n\'a été que partiellement téléversé. Veuillez réessayer.',
        UPLOAD_ERR_NO_FILE    => 'Code UPLOAD_ERR_NO_FILE (4) : aucun fichier n\'a été sélectionné.',
        UPLOAD_ERR_NO_TMP_DIR => 'Code UPLOAD_ERR_NO_TMP_DIR (6) : dossier temporaire manquant sur le serveur.',
        UPLOAD_ERR_CANT_WRITE => 'Code UPLOAD_ERR_CANT_WRITE (7) : échec de l\'écriture du fichier sur le disque.',
        UPLOAD_ERR_EXTENSION  => 'Code UPLOAD_ERR_EXTENSION (8) : téléversement interrompu par une extension PHP.',
        default               => sprintf('Erreur inconnue lors du téléversement (code %d).', $errorCode),
    };
}

/**
 * Convertit une valeur de configuration php.ini (ex. "8M", "128K") en octets.
 */
function parse_ini_size_bytes(string $value): int
{
    $trimmed = trim($value);
    if ($trimmed === '' || $trimmed === '0' || $trimmed === '-1') {
        return 0;
    }

    $unit = strtolower(substr($trimmed, -1));
    $number = (int) $trimmed;

    return match ($unit) {
        'g'     => $number * 1024 * 1024 * 1024,
        'm'     => $number * 1024 * 1024,
        'k'     => $number * 1024,
        default => (int) $trimmed,
    };
}

/**
 * Détecte un dépassement silencieux de post_max_size (quand $_POST et $_FILES sont vidés par PHP).
 */
function is_post_max_size_exceeded(): bool
{
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        return false;
    }

    $contentLength = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
    $postMaxBytes = parse_ini_size_bytes((string) ini_get('post_max_size'));

    return $contentLength > 0
        && $postMaxBytes > 0
        && $contentLength > $postMaxBytes
        && empty($_POST)
        && empty($_FILES);
}

/**
 * Nettoie le nom d'origine du fichier pour un stockage et un affichage sûrs.
 */
function sanitize_original_filename(string $rawName): string
{
    $normalized = str_replace('\\', '/', $rawName);
    $base = basename($normalized);
    // Supprimer les caractères de contrôle et caractères bidirectionnels dangereux
    $clean = preg_replace('/[\x00-\x1F\x7F]/u', '', $base) ?? '';
    $clean = preg_replace('/\s+/u', ' ', trim($clean)) ?? '';

    if ($clean === '' || $clean === '.' || $clean === '..') {
        return 'fichier';
    }

    if (mb_strlen($clean, 'UTF-8') > 200) {
        $ext = pathinfo($clean, PATHINFO_EXTENSION);
        $name = pathinfo($clean, PATHINFO_FILENAME);
        $suffix = $ext !== '' ? '.' . $ext : '';
        $clean = mb_substr($name, 0, 200 - mb_strlen($suffix, 'UTF-8'), 'UTF-8') . $suffix;
    }

    return $clean;
}

/**
 * Nettoie et valide le libellé optionnel fourni par l'utilisateur.
 *
 * @return array{ok: bool, value: ?string, error: ?string}
 */
function validate_file_title(?string $rawTitle): array
{
    if ($rawTitle === null) {
        return ['ok' => true, 'value' => null, 'error' => null];
    }

    $clean = preg_replace('/[\x00-\x1F\x7F]/u', '', $rawTitle) ?? '';
    $clean = trim(preg_replace('/\s+/u', ' ', $clean) ?? '');

    if ($clean === '') {
        return ['ok' => true, 'value' => null, 'error' => null];
    }

    if (mb_strlen($clean, 'UTF-8') > 120) {
        return [
            'ok'    => false,
            'value' => null,
            'error' => 'Le titre descriptif ne doit pas dépasser 120 caractères.',
        ];
    }

    return ['ok' => true, 'value' => $clean, 'error' => null];
}

/**
 * Détecte le type MIME réel d'un fichier côté serveur sans émettre d'avertissement.
 */
function detect_real_mime_type(string $filePath): ?string
{
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime = @$finfo->file($filePath);
    if (is_string($mime) && $mime !== '') {
        return $mime;
    }

    $sample = @file_get_contents($filePath, false, null, 0, 65536);
    if (is_string($sample) && $sample !== '') {
        $bufferMime = @$finfo->buffer($sample);
        if (is_string($bufferMime) && $bufferMime !== '') {
            return $bufferMime;
        }
    }

    return null;
}

/**
 * Vérifie la signature binaire / structurelle du fichier selon son type.
 *
 * @param array{category: 'image'|'document', mimes: list<string>, label: string, previewable: bool, imagetype?: int} $spec
 */
function verify_file_signature(string $filePath, string $extension, array $spec): bool
{
    if ($spec['category'] === 'image') {
        $info = @getimagesize($filePath);
        if (!is_array($info) || !isset($info[2])) {
            return false;
        }
        return isset($spec['imagetype']) && $info[2] === $spec['imagetype'];
    }

    $handle = @fopen($filePath, 'rb');
    if ($handle === false) {
        return false;
    }

    $head = fread($handle, 4096);
    fclose($handle);

    if ($head === false || $head === '') {
        return false;
    }

    return match ($extension) {
        'pdf'          => str_starts_with($head, '%PDF-'),
        'docx', 'xlsx' => str_starts_with($head, "PK\x03\x04"),
        'txt', 'csv'   => !str_contains($head, "\0") && mb_check_encoding($head, 'UTF-8'),
        default        => false,
    };
}

/**
 * Valide un fichier issu de $_FILES et le déplace vers un nom unique sécurisé.
 *
 * @param array<string, mixed> $fileEntry
 * @param ?callable(string, string): bool $customMover Pour les tests automatisés uniquement
 * @return array{
 *     ok: bool,
 *     error: ?string,
 *     data: ?array{
 *         original_name: string,
 *         stored_name: string,
 *         title: ?string,
 *         category: 'image'|'document',
 *         mime_type: string,
 *         extension: string,
 *         size_bytes: int,
 *         sha256_hash: string
 *     }
 * }
 */
function validate_and_store_upload(
    array $fileEntry,
    ?string $rawTitle = null,
    ?callable $customMover = null
): array {
    $titleCheck = validate_file_title($rawTitle);
    if (!$titleCheck['ok']) {
        return ['ok' => false, 'error' => $titleCheck['error'], 'data' => null];
    }

    if (!isset($fileEntry['error'], $fileEntry['tmp_name'], $fileEntry['name'], $fileEntry['size'])) {
        return [
            'ok'    => false,
            'error' => 'Aucune donnée de fichier valide n\'a été reçue par le serveur.',
            'data'  => null,
        ];
    }

    $errorCode = is_int($fileEntry['error']) ? $fileEntry['error'] : (int) $fileEntry['error'];
    if ($errorCode !== UPLOAD_ERR_OK) {
        return [
            'ok'    => false,
            'error' => upload_error_message($errorCode),
            'data'  => null,
        ];
    }

    $tmpPath = (string) $fileEntry['tmp_name'];
    if ($tmpPath === '' || !is_file($tmpPath)) {
        return [
            'ok'    => false,
            'error' => 'Le fichier temporaire est introuvable sur le serveur.',
            'data'  => null,
        ];
    }

    if ($customMover === null && !is_uploaded_file($tmpPath)) {
        return [
            'ok'    => false,
            'error' => 'Rejet de sécurité : le fichier ne provient pas d\'un téléversement HTTP valide.',
            'data'  => null,
        ];
    }

    $realSize = @filesize($tmpPath);
    if ($realSize === false || $realSize <= 0) {
        return [
            'ok'    => false,
            'error' => 'Le fichier téléversé est vide (0 octet).',
            'data'  => null,
        ];
    }

    if ($realSize > UPLOAD_MAX_BYTES) {
        return [
            'ok'    => false,
            'error' => sprintf(
                'Le fichier (%s) dépasse la taille maximale autorisée de %s.',
                format_bytes((int) $realSize),
                format_bytes(UPLOAD_MAX_BYTES)
            ),
            'data'  => null,
        ];
    }

    $originalName = sanitize_original_filename((string) $fileEntry['name']);
    $extension = strtolower((string) pathinfo($originalName, PATHINFO_EXTENSION));
    $allowedTypes = get_allowed_file_types();

    if ($extension === '' || !isset($allowedTypes[$extension])) {
        return [
            'ok'    => false,
            'error' => sprintf(
                'Extension non autorisée (.%s). Formats acceptés : %s.',
                $extension !== '' ? $extension : 'aucune',
                implode(', ', array_keys($allowedTypes))
            ),
            'data'  => null,
        ];
    }

    $spec = $allowedTypes[$extension];

    $detectedMime = detect_real_mime_type($tmpPath);
    if ($detectedMime === null || !in_array($detectedMime, $spec['mimes'], true)) {
        return [
            'ok'    => false,
            'error' => sprintf(
                'Type MIME réel incompatible (%s) pour l\'extension .%s.',
                $detectedMime ?? 'inconnu',
                $extension
            ),
            'data'  => null,
        ];
    }

    if (!verify_file_signature($tmpPath, $extension, $spec)) {
        return [
            'ok'    => false,
            'error' => 'Le contenu binaire du fichier ne correspond pas à son format déclaré.',
            'data'  => null,
        ];
    }

    if (!is_dir(UPLOAD_DIR) && !mkdir(UPLOAD_DIR, 0755, true) && !is_dir(UPLOAD_DIR)) {
        return [
            'ok'    => false,
            'error' => 'Impossible de préparer le répertoire de stockage sur le serveur.',
            'data'  => null,
        ];
    }

    // Nommage unique aléatoire : empêche l'écrasement et toute traversée de chemin
    $storedName = sprintf('%s_%s.%s', gmdate('Ymd_His'), bin2hex(random_bytes(12)), $extension);
    $destination = UPLOAD_DIR . DIRECTORY_SEPARATOR . $storedName;

    $moved = $customMover !== null
        ? (bool) $customMover($tmpPath, $destination)
        : move_uploaded_file($tmpPath, $destination);

    if (!$moved || !is_file($destination)) {
        return [
            'ok'    => false,
            'error' => 'Impossible de déplacer le fichier téléversé dans le dossier de stockage.',
            'data'  => null,
        ];
    }

    @chmod($destination, 0644);
    $sha256 = hash_file('sha256', $destination);
    if ($sha256 === false) {
        @unlink($destination);
        return [
            'ok'    => false,
            'error' => 'Impossible de calculer l\'empreinte d\'intégrité du fichier.',
            'data'  => null,
        ];
    }

    // Normaliser le MIME affiché/enregistré pour docx/xlsx si finfo a renvoyé application/zip
    $canonicalMime = $detectedMime === 'application/zip' ? $spec['mimes'][0] : $detectedMime;

    return [
        'ok'    => true,
        'error' => null,
        'data'  => [
            'original_name' => $originalName,
            'stored_name'   => $storedName,
            'title'         => $titleCheck['value'],
            'category'      => $spec['category'],
            'mime_type'     => $canonicalMime,
            'extension'     => $extension,
            'size_bytes'    => (int) $realSize,
            'sha256_hash'   => $sha256,
        ],
    ];
}

/**
 * Résout en toute sécurité le chemin absolu d'un fichier stocké (anti path-traversal).
 */
function resolve_stored_file_path(string $storedName): ?string
{
    if (preg_match('/^[0-9]{8}_[0-9]{6}_[a-f0-9]{24}\.[a-z0-9]{2,5}$/', $storedName) !== 1) {
        return null;
    }

    $uploadRoot = realpath(UPLOAD_DIR);
    if ($uploadRoot === false) {
        return null;
    }

    $candidate = $uploadRoot . DIRECTORY_SEPARATOR . $storedName;
    $resolved = realpath($candidate);
    if ($resolved === false || !is_file($resolved)) {
        return null;
    }

    if (dirname($resolved) !== $uploadRoot) {
        return null;
    }

    return $resolved;
}

/**
 * Supprime un fichier stocké sur le disque après vérification stricte du chemin.
 */
function delete_stored_file(string $storedName): bool
{
    $resolved = resolve_stored_file_path($storedName);
    if ($resolved === null) {
        return false;
    }

    return @unlink($resolved);
}
