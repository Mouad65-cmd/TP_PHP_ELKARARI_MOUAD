'use strict';

document.addEventListener('DOMContentLoaded', () => {
    const MAX_BYTES = 5 * 1024 * 1024;
    const ALLOWED_EXT = new Set([
        'jpg', 'jpeg', 'png', 'gif', 'webp',
        'pdf', 'txt', 'csv', 'docx', 'xlsx'
    ]);

    const dropzone = document.getElementById('dropzone');
    const fileInput = document.getElementById('fichier');
    const selectedInfo = document.getElementById('selected-file-info');
    const warningEl = document.getElementById('client-file-warning');

    const formatBytes = (bytes) => {
        if (bytes < 1024) {
            return `${bytes} o`;
        }
        if (bytes < 1024 * 1024) {
            return `${(bytes / 1024).toFixed(1).replace('.', ',')} Ko`;
        }
        return `${(bytes / (1024 * 1024)).toFixed(2).replace('.', ',')} Mo`;
    };

    const inspectSelectedFile = () => {
        if (!fileInput || !selectedInfo || !warningEl) {
            return;
        }

        const file = fileInput.files && fileInput.files[0];
        if (!file) {
            selectedInfo.textContent = 'Images : JPG, PNG, GIF, WebP · Documents : PDF, TXT, CSV, DOCX, XLSX (max 5 Mo)';
            warningEl.hidden = true;
            warningEl.textContent = '';
            return;
        }

        selectedInfo.textContent = `${file.name} (${formatBytes(file.size)})`;

        const parts = file.name.toLowerCase().split('.');
        const ext = parts.length > 1 ? parts[parts.length - 1] : '';

        if (!ALLOWED_EXT.has(ext)) {
            warningEl.textContent = `Avertissement : l'extension .${ext || 'inconnue'} n'est pas autorisée et sera rejetée par le serveur.`;
            warningEl.hidden = false;
            return;
        }

        if (file.size === 0) {
            warningEl.textContent = 'Avertissement : ce fichier est vide (0 octet) et sera refusé par le serveur.';
            warningEl.hidden = false;
            return;
        }

        if (file.size > MAX_BYTES) {
            warningEl.textContent = `Avertissement : ce fichier (${formatBytes(file.size)}) dépasse la limite de 5 Mo et sera refusé par le serveur.`;
            warningEl.hidden = false;
            return;
        }

        warningEl.hidden = true;
        warningEl.textContent = '';
    };

    if (fileInput) {
        fileInput.addEventListener('change', inspectSelectedFile);
    }

    if (dropzone) {
        ['dragenter', 'dragover'].forEach((eventName) => {
            dropzone.addEventListener(eventName, () => {
                dropzone.classList.add('is-dragover');
            });
        });

        ['dragleave', 'drop'].forEach((eventName) => {
            dropzone.addEventListener(eventName, () => {
                dropzone.classList.remove('is-dragover');
            });
        });
    }

    document.querySelectorAll('.delete-form').forEach((form) => {
        form.addEventListener('submit', (event) => {
            const filename = form.getAttribute('data-confirm-delete') || 'ce fichier';
            if (!window.confirm(`Confirmer la suppression définitive de "${filename}" ?`)) {
                event.preventDefault();
            }
        });
    });
});
