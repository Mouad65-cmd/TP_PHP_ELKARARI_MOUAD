<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/security.php';

/**
 * Liste les produits avec recherche (LIKE préparé) et tri sécurisé par liste blanche.
 *
 * @return list<array<string, mixed>>
 */
function find_produits(PDO $pdo, string $search = '', string $sort = 'id', string $dir = 'desc'): array
{
    $allowedColumns = [
        'id'         => 'id',
        'nom'        => 'nom',
        'categorie'  => 'categorie',
        'prix'       => 'prix',
        'quantite'   => 'quantite',
        'created_at' => 'created_at',
    ];

    $sortColumn = $allowedColumns[$sort] ?? 'id';
    $sortDir = strtolower($dir) === 'asc' ? 'ASC' : 'DESC';

    $sql = 'SELECT id, nom, categorie, prix, quantite, description, created_at, updated_at FROM produits';
    $params = [];

    $search = trim($search);
    if ($search !== '') {
        $sql .= ' WHERE nom LIKE :term_nom ESCAPE \'\\\\\'
                  OR categorie LIKE :term_cat ESCAPE \'\\\\\'
                  OR description LIKE :term_desc ESCAPE \'\\\\\'';
        $likeTerm = '%' . escape_like($search) . '%';
        $params[':term_nom'] = $likeTerm;
        $params[':term_cat'] = $likeTerm;
        $params[':term_desc'] = $likeTerm;
    }

    $sql .= " ORDER BY {$sortColumn} {$sortDir}";

    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);

    return $stmt->fetchAll();
}

/**
 * Récupère un produit par son identifiant via une requête préparée.
 *
 * @return array<string, mixed>|null
 */
function find_produit_by_id(PDO $pdo, int $id): ?array
{
    if ($id <= 0) {
        return null;
    }

    $stmt = $pdo->prepare(
        'SELECT id, nom, categorie, prix, quantite, description, created_at, updated_at
         FROM produits
         WHERE id = :id'
    );
    $stmt->execute([':id' => $id]);
    $produit = $stmt->fetch();

    return $produit !== false ? $produit : null;
}

/**
 * Insère un nouveau produit via une requête préparée.
 */
function create_produit(PDO $pdo, array $data): int
{
    $stmt = $pdo->prepare(
        'INSERT INTO produits (nom, categorie, prix, quantite, description)
         VALUES (:nom, :categorie, :prix, :quantite, :description)'
    );

    $stmt->execute([
        ':nom'         => $data['nom'],
        ':categorie'   => $data['categorie'],
        ':prix'        => $data['prix'],
        ':quantite'    => $data['quantite'],
        ':description' => $data['description'],
    ]);

    return (int) $pdo->lastInsertId();
}

/**
 * Met à jour un produit existant via une requête préparée.
 */
function update_produit(PDO $pdo, int $id, array $data): bool
{
    $stmt = $pdo->prepare(
        'UPDATE produits
         SET nom = :nom,
             categorie = :categorie,
             prix = :prix,
             quantite = :quantite,
             description = :description
         WHERE id = :id'
    );

    $stmt->execute([
        ':id'          => $id,
        ':nom'         => $data['nom'],
        ':categorie'   => $data['categorie'],
        ':prix'        => $data['prix'],
        ':quantite'    => $data['quantite'],
        ':description' => $data['description'],
    ]);

    return $stmt->rowCount() > 0 || find_produit_by_id($pdo, $id) !== null;
}

/**
 * Supprime un produit par son identifiant via une requête préparée.
 */
function delete_produit(PDO $pdo, int $id): bool
{
    $stmt = $pdo->prepare('DELETE FROM produits WHERE id = :id');
    $stmt->execute([':id' => $id]);

    return $stmt->rowCount() > 0;
}
