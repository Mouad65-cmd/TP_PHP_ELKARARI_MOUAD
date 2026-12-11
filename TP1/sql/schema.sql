-- Base de données pour le TP 01 - CRUD sécurisé (PHP / MySQL PDO)
CREATE DATABASE IF NOT EXISTS `tp01_crud`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `tp01_crud`;

CREATE TABLE IF NOT EXISTS `produits` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `nom` VARCHAR(120) NOT NULL,
    `categorie` VARCHAR(80) NOT NULL,
    `prix` DECIMAL(10, 2) NOT NULL DEFAULT 0.00,
    `quantite` INT UNSIGNED NOT NULL DEFAULT 0,
    `description` TEXT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    INDEX `idx_produits_nom` (`nom`),
    INDEX `idx_produits_categorie` (`categorie`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Données d'exemple initiales
INSERT INTO `produits` (`nom`, `categorie`, `prix`, `quantite`, `description`) VALUES
('Clavier mécanique AZERTY', 'Périphériques', 79.90, 15, 'Clavier rétroéclairé avec switchs tactiles silencieux.'),
('Souris ergonomique sans fil', 'Périphériques', 45.50, 28, 'Souris optique 4000 DPI rechargeable via USB-C.'),
('Écran 27 pouces IPS', 'Moniteurs', 249.00, 8, 'Écran QHD 144Hz avec bordures fines et pied réglable.'),
('Câble HDMI 2.1 (2m)', 'Accessoires', 14.99, 50, 'Câble tressé compatible 4K 120Hz et 8K 60Hz.');
