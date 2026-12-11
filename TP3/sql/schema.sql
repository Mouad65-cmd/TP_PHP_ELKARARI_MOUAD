-- Base de données pour le TP 03 — Mini-application de messagerie instantanée (Chat)
CREATE DATABASE IF NOT EXISTS `tp03_chat`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `tp03_chat`;

CREATE TABLE IF NOT EXISTS `chat_messages` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `pseudo` VARCHAR(30) NOT NULL,
    `message` VARCHAR(500) NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_chat_created_at` (`created_at`),
    INDEX `idx_chat_pseudo` (`pseudo`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Quelques messages initiaux pour illustrer l'historique au premier lancement
INSERT INTO `chat_messages` (`pseudo`, `message`, `created_at`) VALUES
('Système', 'Bienvenue dans le salon de discussion TP 03 ! Choisissez un pseudonyme pour participer.', NOW() - INTERVAL 10 MINUTE),
('Alice', 'Bonjour tout le monde, est-ce que le fil de discussion se met à jour automatiquement ?', NOW() - INTERVAL 6 MINUTE),
('Mouad', 'Oui ! Chaque message est envoyé en POST, validé côté serveur et stocké via requête préparée PDO.', NOW() - INTERVAL 3 MINUTE);
