<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/database.php';

/**
 * Vérifie si l'e-mail ou le nom d'utilisateur existe déjà en base
 * via une requête préparée PDO (aucune concaténation SQL).
 *
 * @return array{email_exists: bool, username_exists: bool}
 */
function find_user_conflicts(PDO $pdo, string $email, string $username): array
{
    $stmt = $pdo->prepare(
        'SELECT email, username FROM users WHERE email = :email OR username = :username LIMIT 2'
    );
    $stmt->execute([
        ':email'    => $email,
        ':username' => $username,
    ]);

    $rows = $stmt->fetchAll();
    $emailExists = false;
    $usernameExists = false;

    foreach ($rows as $row) {
        if (strcasecmp((string) $row['email'], $email) === 0) {
            $emailExists = true;
        }
        if (strcasecmp((string) $row['username'], $username) === 0) {
            $usernameExists = true;
        }
    }

    return [
        'email_exists'    => $emailExists,
        'username_exists' => $usernameExists,
    ];
}

/**
 * Enregistre un utilisateur validé avec hachage sécurisé du mot de passe
 * et requête préparée native PDO.
 *
 * @param array<string, string|bool> $values
 */
function create_user(PDO $pdo, array $values, string $plainPassword): int
{
    $passwordHash = password_hash($plainPassword, PASSWORD_DEFAULT);

    $stmt = $pdo->prepare(
        'INSERT INTO users (
            first_name,
            last_name,
            username,
            email,
            phone,
            country,
            website,
            bio,
            password_hash,
            accepted_terms_at
        ) VALUES (
            :first_name,
            :last_name,
            :username,
            :email,
            :phone,
            :country,
            :website,
            :bio,
            :password_hash,
            NOW()
        )'
    );

    $stmt->execute([
        ':first_name'    => (string) $values['first_name'],
        ':last_name'     => (string) $values['last_name'],
        ':username'      => (string) $values['username'],
        ':email'         => (string) $values['email'],
        ':phone'         => (string) $values['phone'],
        ':country'       => (string) $values['country'],
        ':website'       => $values['website'] !== '' ? (string) $values['website'] : null,
        ':bio'           => $values['bio'] !== '' ? (string) $values['bio'] : null,
        ':password_hash' => $passwordHash,
    ]);

    return (int) $pdo->lastInsertId();
}

/**
 * Récupère les données publiques d'un utilisateur inscrit par son identifiant
 * (sans jamais exposer le champ password_hash).
 *
 * @return array<string, mixed>|null
 */
function find_user_by_id(PDO $pdo, int $id): ?array
{
    if ($id <= 0) {
        return null;
    }

    $stmt = $pdo->prepare(
        'SELECT id, first_name, last_name, username, email, phone, country, website, bio, created_at
         FROM users
         WHERE id = :id
         LIMIT 1'
    );
    $stmt->bindValue(':id', $id, PDO::PARAM_INT);
    $stmt->execute();

    $row = $stmt->fetch();

    return is_array($row) ? $row : null;
}
