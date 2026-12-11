-- Base de données pour le TP 05 : Système d'authentification par sessions
CREATE DATABASE IF NOT EXISTS tp5_auth
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE tp5_auth;

CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) NOT NULL UNIQUE,
  email VARCHAR(120) NOT NULL UNIQUE,
  full_name VARCHAR(100) NOT NULL,
  role VARCHAR(30) NOT NULL DEFAULT 'Membre',
  password_hash VARCHAR(255) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Compte de démonstration (mot de passe : Demo@2026!)
-- Généré avec password_hash('Demo@2026!', PASSWORD_DEFAULT)
INSERT INTO users (username, email, full_name, role, password_hash)
VALUES (
  'mouad',
  'mouad@example.com',
  'Mouad El Karari',
  'Administrateur',
  '$2y$10$c25VRfAYedj7EAGCdMDvzeuqFaIchJ3ORSiPANq/YQp6FhpxPjBca'
)
ON DUPLICATE KEY UPDATE username = username;
