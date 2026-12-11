-- Schéma SQL pour le TP 04 — Formulaire d'inscription sécurisé
-- Encodage UTF-8 complet (utf8mb4)

CREATE DATABASE IF NOT EXISTS `tp04_formulaire`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE `tp04_formulaire`;

CREATE TABLE IF NOT EXISTS `users` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `first_name` VARCHAR(60) NOT NULL,
    `last_name` VARCHAR(60) NOT NULL,
    `username` VARCHAR(24) NOT NULL,
    `email` VARCHAR(190) NOT NULL,
    `phone` VARCHAR(25) NOT NULL,
    `country` CHAR(2) NOT NULL,
    `website` VARCHAR(255) DEFAULT NULL,
    `bio` VARCHAR(500) DEFAULT NULL,
    `password_hash` VARCHAR(255) NOT NULL,
    `accepted_terms_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uniq_users_username` (`username`),
    UNIQUE KEY `uniq_users_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
