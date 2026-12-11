<?php
declare(strict_types=1);

/**
 * Configuration de la base de données MySQL (PDO).
 * À adapter selon votre environnement (XAMPP, Laragon, WAMP, etc.).
 */
const DB_HOST = '127.0.0.1';
const DB_PORT = '3306';
const DB_NAME = 'tp2_captcha';
const DB_USER = 'root';
const DB_PASS = '';

/**
 * Retourne une instance PDO configurée contre les injections SQL.
 */
function get_pdo(): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $dsn = sprintf(
        'mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4',
        DB_HOST,
        DB_PORT,
        DB_NAME
    );

    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // Requêtes préparées natives
    ]);

    return $pdo;
}

/**
 * Enregistre un message validé via une requête préparée (protection SQLi).
 *
 * @return array{saved: bool, error: ?string}
 */
function save_contact_message(string $nom, string $email, string $message): array
{
    try {
        $pdo = get_pdo();
        $stmt = $pdo->prepare(
            'INSERT INTO messages (nom, email, message, created_at)
             VALUES (:nom, :email, :message, NOW())'
        );

        $stmt->execute([
            ':nom'     => $nom,
            ':email'   => $email,
            ':message' => $message,
        ]);

        return ['saved' => true, 'error' => null];
    } catch (PDOException $e) {
        // Ne jamais exposer les détails internes SQL à l'utilisateur en production
        error_log('Erreur PDO save_contact_message : ' . $e->getMessage());
        return [
            'saved' => false,
            'error' => 'Base de données non disponible pour le moment (vérifiez config/database.php et schema.sql).',
        ];
    }
}

/**
 * Récupère les derniers messages enregistrés via requête préparée.
 *
 * @return array<int, array{id: int, nom: string, email: string, message: string, created_at: string}>
 */
function get_recent_messages(int $limit = 5): array
{
    try {
        $pdo = get_pdo();
        $stmt = $pdo->prepare(
            'SELECT id, nom, email, message, created_at
             FROM messages
             ORDER BY created_at DESC
             LIMIT :limit'
        );
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    } catch (PDOException $e) {
        error_log('Erreur PDO get_recent_messages : ' . $e->getMessage());
        return [];
    }
}
