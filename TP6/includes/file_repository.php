<?php
declare(strict_types=1);

/**
 * Enregistre les métadonnées d'un fichier téléversé via une requête préparée PDO.
 *
 * @param array{
 *     original_name: string,
 *     stored_name: string,
 *     title: ?string,
 *     category: 'image'|'document',
 *     mime_type: string,
 *     extension: string,
 *     size_bytes: int,
 *     sha256_hash: string
 * } $meta
 */
function insert_uploaded_file(PDO $pdo, array $meta): int
{
    $sql = 'INSERT INTO uploaded_files
            (original_name, stored_name, title, category, mime_type, extension, size_bytes, sha256_hash)
            VALUES
            (:original_name, :stored_name, :title, :category, :mime_type, :extension, :size_bytes, :sha256_hash)';

    $stmt = $pdo->prepare($sql);
    $stmt->bindValue(':original_name', $meta['original_name'], PDO::PARAM_STR);
    $stmt->bindValue(':stored_name', $meta['stored_name'], PDO::PARAM_STR);
    if ($meta['title'] === null) {
        $stmt->bindValue(':title', null, PDO::PARAM_NULL);
    } else {
        $stmt->bindValue(':title', $meta['title'], PDO::PARAM_STR);
    }
    $stmt->bindValue(':category', $meta['category'], PDO::PARAM_STR);
    $stmt->bindValue(':mime_type', $meta['mime_type'], PDO::PARAM_STR);
    $stmt->bindValue(':extension', $meta['extension'], PDO::PARAM_STR);
    $stmt->bindValue(':size_bytes', $meta['size_bytes'], PDO::PARAM_INT);
    $stmt->bindValue(':sha256_hash', $meta['sha256_hash'], PDO::PARAM_STR);
    $stmt->execute();

    return (int) $pdo->lastInsertId();
}

/**
 * Liste les fichiers téléversés avec filtrage sécurisé par requête préparée.
 *
 * @return list<array<string, mixed>>
 */
function list_uploaded_files(PDO $pdo, ?string $category = null, string $search = ''): array
{
    $conditions = [];
    $params = [];

    if ($category === 'image' || $category === 'document') {
        $conditions[] = 'category = :category';
        $params[':category'] = $category;
    }

    $trimmedSearch = trim($search);
    if ($trimmedSearch !== '') {
        // Échapper les jokers SQL LIKE (% et _) en plus de la requête préparée
        $escapedLike = str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $trimmedSearch);
        $conditions[] = '(original_name LIKE :search_name ESCAPE \'\\\\\' OR COALESCE(title, \'\') LIKE :search_title ESCAPE \'\\\\\')';
        $params[':search_name'] = '%' . $escapedLike . '%';
        $params[':search_title'] = '%' . $escapedLike . '%';
    }

    $sql = 'SELECT id, original_name, stored_name, title, category, mime_type, extension, size_bytes, sha256_hash, created_at
            FROM uploaded_files';

    if ($conditions !== []) {
        $sql .= ' WHERE ' . implode(' AND ', $conditions);
    }

    $sql .= ' ORDER BY created_at DESC, id DESC';

    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);

    /** @var list<array<string, mixed>> */
    return $stmt->fetchAll();
}

/**
 * Retourne les statistiques globales de stockage via une requête SQL agrégée.
 *
 * @return array{total_count: int, image_count: int, document_count: int, total_bytes: int}
 */
function get_upload_stats(PDO $pdo): array
{
    $sql = "SELECT
                COUNT(*) AS total_count,
                COALESCE(SUM(CASE WHEN category = 'image' THEN 1 ELSE 0 END), 0) AS image_count,
                COALESCE(SUM(CASE WHEN category = 'document' THEN 1 ELSE 0 END), 0) AS document_count,
                COALESCE(SUM(size_bytes), 0) AS total_bytes
            FROM uploaded_files";

    $stmt = $pdo->prepare($sql);
    $stmt->execute();
    $row = $stmt->fetch();

    if (!is_array($row)) {
        return [
            'total_count'    => 0,
            'image_count'    => 0,
            'document_count' => 0,
            'total_bytes'    => 0,
        ];
    }

    return [
        'total_count'    => (int) $row['total_count'],
        'image_count'    => (int) $row['image_count'],
        'document_count' => (int) $row['document_count'],
        'total_bytes'    => (int) $row['total_bytes'],
    ];
}

/**
 * Récupère un fichier par son identifiant via une requête préparée.
 *
 * @return array<string, mixed>|null
 */
function find_uploaded_file_by_id(PDO $pdo, int $id): ?array
{
    if ($id <= 0) {
        return null;
    }

    $sql = 'SELECT id, original_name, stored_name, title, category, mime_type, extension, size_bytes, sha256_hash, created_at
            FROM uploaded_files
            WHERE id = :id
            LIMIT 1';

    $stmt = $pdo->prepare($sql);
    $stmt->bindValue(':id', $id, PDO::PARAM_INT);
    $stmt->execute();

    $row = $stmt->fetch();

    return is_array($row) ? $row : null;
}

/**
 * Supprime un enregistrement de fichier par son identifiant via une requête préparée.
 */
function delete_uploaded_file_by_id(PDO $pdo, int $id): bool
{
    if ($id <= 0) {
        return false;
    }

    $sql = 'DELETE FROM uploaded_files WHERE id = :id LIMIT 1';
    $stmt = $pdo->prepare($sql);
    $stmt->bindValue(':id', $id, PDO::PARAM_INT);
    $stmt->execute();

    return $stmt->rowCount() > 0;
}
