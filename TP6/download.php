<?php
declare(strict_types=1);

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/includes/security.php';
require_once __DIR__ . '/includes/upload_config.php';
require_once __DIR__ . '/includes/upload_service.php';
require_once __DIR__ . '/includes/file_repository.php';

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');

$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id <= 0) {
    http_response_code(400);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Identifiant de fichier invalide.';
    exit;
}

$mode = filter_input(INPUT_GET, 'mode', FILTER_UNSAFE_RAW);
$isPreviewRequested = ($mode === 'preview');

try {
    $pdo = getPDO();
    $file = find_uploaded_file_by_id($pdo, $id);
} catch (Throwable $e) {
    error_log('[TP6 download] DB error: ' . $e->getMessage());
    http_response_code(500);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Erreur serveur lors de la récupération du fichier.';
    exit;
}

if ($file === null) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Fichier introuvable.';
    exit;
}

$storedName = (string) ($file['stored_name'] ?? '');
$resolvedPath = resolve_stored_file_path($storedName);
if ($resolvedPath === null) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Le fichier physique est absent du serveur.';
    exit;
}

$extension = strtolower((string) ($file['extension'] ?? ''));
$allowedTypes = get_allowed_file_types();
if (!isset($allowedTypes[$extension])) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Type de fichier non autorisé.';
    exit;
}

$spec = $allowedTypes[$extension];
$realMime = detect_real_mime_type($resolvedPath);
if ($realMime === null || !in_array($realMime, $spec['mimes'], true)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Type MIME invalide.';
    exit;
}

$safeInlineImageMimes = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
$canPreviewInline = $isPreviewRequested
    && $spec['previewable'] === true
    && in_array($realMime, $safeInlineImageMimes, true);

$downloadName = sanitize_header_filename((string) ($file['original_name'] ?? $storedName));
$encodedName = rawurlencode($downloadName);
$fileSize = filesize($resolvedPath);

if ($canPreviewInline) {
    header('Content-Type: ' . $realMime);
    header('Content-Disposition: inline; filename="' . $downloadName . '"; filename*=UTF-8\'\'' . $encodedName);
    header('Cache-Control: private, max-age=3600');
} else {
    $servedMime = $realMime === 'application/zip' ? (string) ($file['mime_type'] ?? 'application/octet-stream') : $realMime;
    header('Content-Type: ' . $servedMime);
    header('Content-Disposition: attachment; filename="' . $downloadName . '"; filename*=UTF-8\'\'' . $encodedName);
    header('Cache-Control: no-store, no-cache, must-revalidate');
}

if ($fileSize !== false) {
    header('Content-Length: ' . (string) $fileSize);
}

readfile($resolvedPath);
exit;
