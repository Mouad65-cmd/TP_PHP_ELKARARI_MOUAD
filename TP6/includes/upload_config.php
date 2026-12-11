<?php
declare(strict_types=1);

define('UPLOAD_DIR', dirname(__DIR__) . DIRECTORY_SEPARATOR . 'uploads');
define('UPLOAD_MAX_BYTES', 5 * 1024 * 1024); // 5 Mo

/**
 * Liste blanche stricte des extensions autorisées, de leurs types MIME réels
 * et de leur catégorie métier.
 * Les fichiers SVG et exécutables sont volontairement exclus (risques XSS / RCE).
 *
 * @return array<string, array{
 *     category: 'image'|'document',
 *     mimes: list<string>,
 *     label: string,
 *     previewable: bool,
 *     imagetype?: int
 * }>
 */
function get_allowed_file_types(): array
{
    return [
        'jpg' => [
            'category'    => 'image',
            'mimes'       => ['image/jpeg'],
            'label'       => 'Image JPEG',
            'previewable' => true,
            'imagetype'   => IMAGETYPE_JPEG,
        ],
        'jpeg' => [
            'category'    => 'image',
            'mimes'       => ['image/jpeg'],
            'label'       => 'Image JPEG',
            'previewable' => true,
            'imagetype'   => IMAGETYPE_JPEG,
        ],
        'png' => [
            'category'    => 'image',
            'mimes'       => ['image/png'],
            'label'       => 'Image PNG',
            'previewable' => true,
            'imagetype'   => IMAGETYPE_PNG,
        ],
        'gif' => [
            'category'    => 'image',
            'mimes'       => ['image/gif'],
            'label'       => 'Image GIF',
            'previewable' => true,
            'imagetype'   => IMAGETYPE_GIF,
        ],
        'webp' => [
            'category'    => 'image',
            'mimes'       => ['image/webp'],
            'label'       => 'Image WebP',
            'previewable' => true,
            'imagetype'   => IMAGETYPE_WEBP,
        ],
        'pdf' => [
            'category'    => 'document',
            'mimes'       => ['application/pdf'],
            'label'       => 'Document PDF',
            'previewable' => false,
        ],
        'txt' => [
            'category'    => 'document',
            'mimes'       => ['text/plain'],
            'label'       => 'Fichier texte',
            'previewable' => false,
        ],
        'csv' => [
            'category'    => 'document',
            'mimes'       => ['text/csv', 'text/plain', 'application/csv'],
            'label'       => 'Tableau CSV',
            'previewable' => false,
        ],
        'docx' => [
            'category'    => 'document',
            'mimes'       => [
                'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                'application/zip',
            ],
            'label'       => 'Document Word (.docx)',
            'previewable' => false,
        ],
        'xlsx' => [
            'category'    => 'document',
            'mimes'       => [
                'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                'application/zip',
            ],
            'label'       => 'Classeur Excel (.xlsx)',
            'previewable' => false,
        ],
    ];
}
