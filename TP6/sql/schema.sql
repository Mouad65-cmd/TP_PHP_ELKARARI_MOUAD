-- Schéma SQL pour le TP 06 — Upload sécurisé de fichiers (images & documents)
-- Encodage UTF-8 complet (utf8mb4)

CREATE DATABASE IF NOT EXISTS `tp06_upload`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `tp06_upload`;

CREATE TABLE IF NOT EXISTS `uploaded_files` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `original_name` VARCHAR(255) NOT NULL,
    `stored_name` VARCHAR(100) NOT NULL,
    `title` VARCHAR(120) DEFAULT NULL,
    `category` ENUM('image', 'document') NOT NULL,
    `mime_type` VARCHAR(100) NOT NULL,
    `extension` VARCHAR(16) NOT NULL,
    `size_bytes` BIGINT UNSIGNED NOT NULL,
    `sha256_hash` CHAR(64) NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uniq_uploaded_files_stored_name` (`stored_name`),
    KEY `idx_uploaded_files_category` (`category`),
    KEY `idx_uploaded_files_created_at` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
