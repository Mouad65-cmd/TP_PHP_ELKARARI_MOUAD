'use strict';

document.addEventListener('DOMContentLoaded', () => {
    // 1. Affichage / masquage des champs mot de passe (DOM sûr sans innerHTML)
    document.querySelectorAll('[data-toggle-password]').forEach((button) => {
        button.addEventListener('click', () => {
            const targetId = button.getAttribute('data-toggle-password');
            const input = targetId ? document.getElementById(targetId) : null;
            if (!input) {
                return;
            }

            const isHidden = input.getAttribute('type') === 'password';
            input.setAttribute('type', isHidden ? 'text' : 'password');
            button.setAttribute('aria-pressed', isHidden ? 'true' : 'false');
            button.textContent = isHidden ? 'Masquer' : 'Afficher';
        });
    });

    // 2. Indicateur visuel de robustesse du mot de passe (la validation reste côté serveur)
    const passwordInput = document.getElementById('password');
    const strengthFill = document.getElementById('password-strength-fill');
    const strengthText = document.getElementById('password-strength-text');

    const rules = {
        length: (value) => value.length >= 10,
        lower: (value) => /[a-z]/.test(value),
        upper: (value) => /[A-Z]/.test(value),
        digit: (value) => /\d/.test(value),
        special: (value) => /[^a-zA-Z0-9\s]/.test(value),
        nospace: (value) => value.length > 0 && !/\s/.test(value),
    };

    if (passwordInput && strengthFill && strengthText) {
        const updateStrengthUI = () => {
            const value = passwordInput.value;
            let score = 0;

            Object.entries(rules).forEach(([ruleKey, checkFn]) => {
                const passed = checkFn(value);
                if (passed && ruleKey !== 'nospace') {
                    score += 1;
                }
                const item = document.querySelector(`[data-password-rule="${ruleKey}"]`);
                if (item) {
                    item.classList.toggle('met', passed);
                }
            });

            if (value === '') {
                strengthFill.removeAttribute('data-level');
                strengthText.textContent = 'Robustesse : non évaluée';
                return;
            }

            let level = 'weak';
            let label = 'Faible';

            if (value.length >= 14 && score === 5 && !/\s/.test(value)) {
                level = 'strong';
                label = 'Très robuste';
            } else if (score === 5 && !/\s/.test(value)) {
                level = 'good';
                label = 'Robuste';
            } else if (score >= 3) {
                level = 'medium';
                label = 'Moyen';
            }

            strengthFill.setAttribute('data-level', level);
            strengthText.textContent = `Robustesse : ${label}`;
        };

        passwordInput.addEventListener('input', updateStrengthUI);
        updateStrengthUI();
    }

    // 3. Compteur de caractères de la biographie
    const bioInput = document.getElementById('bio');
    const bioCounter = document.getElementById('bio-counter');

    if (bioInput && bioCounter) {
        const updateBioCount = () => {
            bioCounter.textContent = `${bioInput.value.length} / 500 caractères`;
        };
        bioInput.addEventListener('input', updateBioCount);
        updateBioCount();
    }
});
