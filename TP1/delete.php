<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/produit_repository.php';

init_secure_session();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    set_flash('error', 'Action non autorisée.');
    header('Location: index.php');
    exit;
}

if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
    set_flash('error', 'Jeton de sécurité invalide. Suppression annulée.');
    header('Location: index.php');
    exit;
}

$id = filter_input(INPUT_POST, 'id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

if ($id === false || $id === null) {
    set_flash('error', 'Identifiant de produit invalide.');
    header('Location: index.php');
    exit;
}

try {
    $pdo = getPDO();
    $produit = find_produit_by_id($pdo, $id);

    if ($produit === null) {
        set_flash('error', 'Produit introuvable ou déjà supprimé.');
    } else {
        delete_produit($pdo, $id);
        set_flash('success', 'Le produit « ' . $produit['nom'] . ' » a été supprimé.');
    }
} catch (Throwable $e) {
    error_log('[TP01 CRUD] Erreur PDO delete.php : ' . $e->getMessage());
    set_flash('error', 'Impossible de supprimer le produit.');
}

header('Location: index.php');
exit;
