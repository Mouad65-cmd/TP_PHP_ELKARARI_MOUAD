<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/security.php';

/**
 * Insère un message validé en base de données via une requête préparée PDO
 * et retourne l'enregistrement créé avec son horodatage exact.
 *
 * @return array{id: int, pseudo: string, message: string, created_at: string}
 */
function create_chat_message(PDO $pdo, string $pseudo, string $message): array
{
    $stmt = $pdo->prepare(
        'INSERT INTO chat_messages (pseudo, message) VALUES (:pseudo, :message)'
    );

    $stmt->execute([
        ':pseudo'  => $pseudo,
        ':message' => $message,
    ]);

    $id = (int) $pdo->lastInsertId();

    $selectStmt = $pdo->prepare(
        'SELECT id, pseudo, message, created_at
         FROM chat_messages
         WHERE id = :id
         LIMIT 1'
    );
    $selectStmt->bindValue(':id', $id, PDO::PARAM_INT);
    $selectStmt->execute();

    $row = $selectStmt->fetch();
    if (is_array($row)) {
        return [
            'id'         => (int) $row['id'],
            'pseudo'     => (string) $row['pseudo'],
            'message'    => (string) $row['message'],
            'created_at' => (string) $row['created_at'],
        ];
    }

    return [
        'id'         => $id,
        'pseudo'     => $pseudo,
        'message'    => $message,
        'created_at' => date('Y-m-d H:i:s'),
    ];
}

/**
 * Récupère les N derniers messages et les restitue dans l'ordre chronologique
 * (du plus ancien des N au plus récent).
 *
 * @return list<array{id: int, pseudo: string, message: string, created_at: string}>
 */
function get_recent_messages(PDO $pdo, int $limit = CHAT_DEFAULT_LIMIT): array
{
    $safeLimit = validate_message_limit($limit);

    $stmt = $pdo->prepare(
        'SELECT id, pseudo, message, created_at
         FROM chat_messages
         ORDER BY id DESC
         LIMIT :limit'
    );
    $stmt->bindValue(':limit', $safeLimit, PDO::PARAM_INT);
    $stmt->execute();

    $rows = $stmt->fetchAll();

    // Inverse l'ordre pour afficher chronologiquement du haut vers le bas
    $chronological = array_reverse($rows);

    return array_map(
        static fn (array $row): array => [
            'id'         => (int) $row['id'],
            'pseudo'     => (string) $row['pseudo'],
            'message'    => (string) $row['message'],
            'created_at' => (string) $row['created_at'],
        ],
        $chronological
    );
}

/**
 * Compte le nombre total de messages archivés dans le salon.
 */
function count_total_messages(PDO $pdo): int
{
    $stmt = $pdo->query('SELECT COUNT(*) FROM chat_messages');
    return (int) $stmt->fetchColumn();
}
