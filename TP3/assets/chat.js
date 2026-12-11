'use strict';

(function () {
    const feed = document.getElementById('chat-feed');
    if (!feed) {
        return;
    }

    const statsEl = document.getElementById('message-stats');
    const limitSelect = document.getElementById('limit-select');
    const autoToggle = document.getElementById('auto-refresh-toggle');
    const liveStatus = document.getElementById('live-status');
    const liveStatusText = document.getElementById('live-status-text');
    const manualRefreshBtn = document.getElementById('manual-refresh-btn');
    const chatForm = document.getElementById('chat-form');
    const messageInput = document.getElementById('message-input');
    const sendBtn = document.getElementById('send-btn');
    const charCounter = document.getElementById('char-counter');
    const jsAlert = document.getElementById('js-alert');

    const AUTO_REFRESH_MS = 3000;
    const maxLen = parseInt(feed.dataset.maxLen || '500', 10);
    let currentLimit = parseInt(feed.dataset.limit || '30', 10);
    let csrfToken = feed.dataset.csrf || '';
    let refreshTimer = null;
    let isFetching = false;

    function showAlert(message) {
        if (!jsAlert) {
            return;
        }
        jsAlert.textContent = message;
        jsAlert.classList.remove('hidden');
    }

    function clearAlert() {
        if (!jsAlert) {
            return;
        }
        jsAlert.textContent = '';
        jsAlert.classList.add('hidden');
    }

    function isNearBottom() {
        return feed.scrollHeight - feed.scrollTop - feed.clientHeight < 64;
    }

    function scrollToBottom() {
        feed.scrollTop = feed.scrollHeight;
    }

    function updateLiveIndicator(isAuto, suffix) {
        if (!liveStatus || !liveStatusText) {
            return;
        }
        if (isAuto) {
            liveStatus.classList.remove('is-paused');
            liveStatusText.textContent = suffix ? 'En direct (' + suffix + ')' : 'En direct';
        } else {
            liveStatus.classList.add('is-paused');
            liveStatusText.textContent = 'En pause';
        }
    }

    /**
     * Construit un élément de message uniquement via createElement / textContent
     * (aucun recours à innerHTML afin d'empêcher toute injection XSS côté DOM).
     */
    function buildMessageElement(msg) {
        const article = document.createElement('article');
        article.className = msg.isMine ? 'message-item is-mine' : 'message-item';
        article.setAttribute('data-message-id', String(msg.id));

        const avatar = document.createElement('div');
        const avatarIndex = Number.isInteger(msg.avatarIndex) ? msg.avatarIndex : 0;
        avatar.className = 'avatar avatar-' + avatarIndex;
        avatar.setAttribute('aria-hidden', 'true');
        avatar.textContent = String(msg.initial || '?');

        const bubble = document.createElement('div');
        bubble.className = 'message-bubble';

        const header = document.createElement('header');
        header.className = 'message-header';

        const authorSpan = document.createElement('span');
        authorSpan.className = 'message-author';
        authorSpan.appendChild(document.createTextNode(String(msg.pseudo || '')));

        if (msg.isMine) {
            const selfTag = document.createElement('span');
            selfTag.className = 'self-tag';
            selfTag.textContent = 'Vous';
            authorSpan.appendChild(selfTag);
        }

        const timeEl = document.createElement('time');
        timeEl.className = 'message-time';
        timeEl.setAttribute('datetime', String(msg.createdAt || ''));
        timeEl.textContent = String(msg.formattedTime || '');

        header.appendChild(authorSpan);
        header.appendChild(timeEl);

        const body = document.createElement('div');
        body.className = 'message-body';
        const lines = String(msg.message || '').split('\n');
        lines.forEach(function (line, idx) {
            if (idx > 0) {
                body.appendChild(document.createElement('br'));
            }
            body.appendChild(document.createTextNode(line));
        });

        bubble.appendChild(header);
        bubble.appendChild(body);
        article.appendChild(avatar);
        article.appendChild(bubble);

        return article;
    }

    function renderMessages(messages, totalCount, forceScroll) {
        const shouldScroll = forceScroll || isNearBottom();
        const fragment = document.createDocumentFragment();

        if (!Array.isArray(messages) || messages.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'empty-state';
            empty.id = 'empty-state';

            const p = document.createElement('p');
            p.textContent = 'Aucun message dans ce salon pour le moment.';
            const span = document.createElement('span');
            span.textContent = 'Soyez le premier à lancer la conversation !';

            empty.appendChild(p);
            empty.appendChild(span);
            fragment.appendChild(empty);
        } else {
            messages.forEach(function (msg) {
                fragment.appendChild(buildMessageElement(msg));
            });
        }

        feed.replaceChildren(fragment);

        if (statsEl) {
            const displayed = Array.isArray(messages) ? messages.length : 0;
            const total = Number.isFinite(totalCount) ? totalCount : displayed;
            statsEl.textContent = displayed + ' affichés / ' + total + ' au total';
        }

        if (shouldScroll) {
            scrollToBottom();
        }
    }

    async function fetchMessages(forceScroll) {
        if (isFetching) {
            return;
        }
        isFetching = true;

        try {
            const response = await fetch('api.php?limit=' + encodeURIComponent(String(currentLimit)), {
                method: 'GET',
                headers: {
                    'Accept': 'application/json'
                },
                cache: 'no-store'
            });

            const data = await response.json();
            if (!response.ok || !data.ok) {
                showAlert(data.error || 'Impossible d\'actualiser le fil de discussion.');
                return;
            }

            clearAlert();
            renderMessages(data.messages, data.totalCount, Boolean(forceScroll));
            if (autoToggle && autoToggle.checked && data.serverTime) {
                updateLiveIndicator(true, data.serverTime);
            }
        } catch (_err) {
            showAlert('Erreur réseau lors de l\'actualisation du fil de discussion.');
        } finally {
            isFetching = false;
        }
    }

    function startAutoRefresh() {
        stopAutoRefresh();
        updateLiveIndicator(true);
        refreshTimer = window.setInterval(function () {
            if (!document.hidden) {
                fetchMessages(false);
            }
        }, AUTO_REFRESH_MS);
    }

    function stopAutoRefresh() {
        if (refreshTimer !== null) {
            window.clearInterval(refreshTimer);
            refreshTimer = null;
        }
        updateLiveIndicator(false);
    }

    function updateCharCounter() {
        if (!messageInput || !charCounter) {
            return;
        }
        const len = Array.from(messageInput.value).length;
        charCounter.textContent = len + ' / ' + maxLen;
        if (len >= Math.floor(maxLen * 0.85)) {
            charCounter.classList.add('is-near-limit');
        } else {
            charCounter.classList.remove('is-near-limit');
        }
    }

    if (autoToggle) {
        autoToggle.addEventListener('change', function () {
            if (autoToggle.checked) {
                fetchMessages(false);
                startAutoRefresh();
            } else {
                stopAutoRefresh();
            }
        });
    }

    if (manualRefreshBtn) {
        manualRefreshBtn.addEventListener('click', function (event) {
            event.preventDefault();
            fetchMessages(true);
        });
    }

    if (limitSelect) {
        limitSelect.addEventListener('change', function () {
            const selected = parseInt(limitSelect.value, 10);
            if (!Number.isNaN(selected)) {
                currentLimit = selected;
                feed.dataset.limit = String(selected);
                if (manualRefreshBtn) {
                    manualRefreshBtn.setAttribute('href', 'index.php?limit=' + encodeURIComponent(String(selected)));
                }
                if (chatForm) {
                    const hiddenLimit = chatForm.querySelector('input[name="limit"]');
                    if (hiddenLimit) {
                        hiddenLimit.value = String(selected);
                    }
                }
                if (window.history && typeof window.history.replaceState === 'function') {
                    window.history.replaceState(null, '', 'index.php?limit=' + encodeURIComponent(String(selected)));
                }
                fetchMessages(true);
            }
        });
    }

    if (messageInput) {
        updateCharCounter();
        messageInput.addEventListener('input', updateCharCounter);

        messageInput.addEventListener('keydown', function (event) {
            if (event.key === 'Enter' && !event.shiftKey) {
                event.preventDefault();
                if (chatForm && typeof chatForm.requestSubmit === 'function') {
                    chatForm.requestSubmit();
                } else if (chatForm) {
                    chatForm.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
                }
            }
        });
    }

    if (chatForm && messageInput) {
        chatForm.addEventListener('submit', async function (event) {
            event.preventDefault();

            const rawValue = messageInput.value.trim();
            if (rawValue === '') {
                showAlert('Le message ne peut pas être vide.');
                messageInput.focus();
                return;
            }

            if (sendBtn) {
                sendBtn.disabled = true;
            }

            try {
                const formData = new FormData();
                formData.append('action', 'send_message');
                formData.append('limit', String(currentLimit));
                formData.append('csrf_token', csrfToken);
                formData.append('message', messageInput.value);

                const response = await fetch('api.php', {
                    method: 'POST',
                    headers: {
                        'Accept': 'application/json',
                        'X-CSRF-Token': csrfToken
                    },
                    body: formData
                });

                const data = await response.json();
                if (!response.ok || !data.ok) {
                    showAlert(data.error || 'Impossible d\'envoyer le message.');
                    return;
                }

                clearAlert();
                messageInput.value = '';
                updateCharCounter();
                renderMessages(data.messages, data.totalCount, true);
                if (autoToggle && autoToggle.checked && data.serverTime) {
                    updateLiveIndicator(true, data.serverTime);
                }
                messageInput.focus();
            } catch (_err) {
                showAlert('Erreur réseau lors de l\'envoi du message.');
            } finally {
                if (sendBtn) {
                    sendBtn.disabled = false;
                }
            }
        });
    }

    // Positionnement initial sur les messages les plus récents
    scrollToBottom();
    if (!autoToggle || autoToggle.checked) {
        startAutoRefresh();
    }
})();
