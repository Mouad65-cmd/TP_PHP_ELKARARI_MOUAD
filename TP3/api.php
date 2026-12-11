<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/chat_repository.php';

send_security_headers();
init_secure_session();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

/**
 * Envoie une réponse JSON normalisée et termine l'exécution.
 *
 * @param array<string, mixed> $payload
 */
function json_response(int $statusCode, array $payload): never
{
    http_response_code($statusCode);
    echo json_encode(
        $payload,
        JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
    );
    exit;
}

/**
 * Formate la liste des messages pour le client JavaScript.
 * Les chaînes restent brutes dans le JSON : le client doit impérativement
 * les insérer via textContent (jamais innerHTML) afin d'éviter toute faille XSS.
 *
 * @param list<array{id: int, pseudo: string, message: string, created_at: string}> $messages
 * @return list<array<string, mixed>>
 */
function format_messages_payload(array $messages, ?string $currentPseudo): array
{
    return array_map(
        static fn (array $msg): array => [
            'id'            => $msg['id'],
            'pseudo'        => $msg['pseudo'],
            'message'       => $msg['message'],
            'createdAt'     => $msg['created_at'],
            'formattedTime' => format_chat_timestamp($msg['created_at']),
            'avatarIndex'   => pseudo_avatar_index($msg['pseudo']),
            'initial'       => mb_strtoupper(mb_substr($msg['pseudo'], 0, 1, 'UTF-8'), 'UTF-8'),
            'isMine'        => $currentPseudo !== null && $msg['pseudo'] === $currentPseudo,
        ],
        $messages
    );
}

try {
    $pdo = getPDO();
} catch (Throwable $e) {
    error_log('[TP03 Chat API] Erreur PDO : ' . $e->getMessage());
    json_response(503, [
        'ok'    => false,
        'error' => 'Base de données indisponible pour le moment. Vérifiez config/database.php et sql/schema.sql.',
    ]);
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$currentPseudo = get_current_pseudo();

if ($method === 'GET') {
    $limit = validate_message_limit($_GET['limit'] ?? CHAT_DEFAULT_LIMIT);

    try {
        $messages = get_recent_messages($pdo, $limit);
        $totalCount = count_total_messages($pdo);

        json_response(200, [
            'ok'            => true,
            'limit'         => $limit,
            'totalCount'    => $totalCount,
            'currentPseudo' => $currentPseudo,
            'serverTime'    => date('H:i:s'),
            'messages'      => format_messages_payload($messages, $currentPseudo),
        ]);
    } catch (Throwable $e) {
        error_log('[TP03 Chat API] Erreur lecture messages : ' . $e->getMessage());
        json_response(500, [
            'ok'    => false,
            'error' => 'Impossible de charger les messages pour le moment.',
        ]);
    }
}

if ($method === 'POST') {
    $submittedCsrf = $_POST['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? null);
    if (!verify_csrf_token(is_string($submittedCsrf) ? $submittedCsrf : null)) {
        json_response(403, [
            'ok'    => false,
            'error' => 'Jeton de sécurité (CSRF) invalide. Rechargez la page.',
        ]);
    }

    $action = (string) ($_POST['action'] ?? 'send_message');
    $limit = validate_message_limit($_POST['limit'] ?? CHAT_DEFAULT_LIMIT);

    if ($action === 'send_message') {
        if ($currentPseudo === null) {
            json_response(400, [
                'ok'    => false,
                'error' => 'Vous devez d\'abord choisir un pseudonyme avant d\'envoyer un message.',
            ]);
        }

        if (!check_rate_limit()) {
            json_response(429, [
                'ok'    => false,
                'error' => 'Vous envoyez des messages trop rapidement. Patientez quelques secondes.',
            ]);
        }

        $validation = validate_chat_message($_POST['message'] ?? '');
        if (!$validation['valid']) {
            json_response(422, [
                'ok'    => false,
                'error' => $validation['error'],
            ]);
        }

        try {
            $created = create_chat_message($pdo, $currentPseudo, $validation['value']);
            $messages = get_recent_messages($pdo, $limit);
            $totalCount = count_total_messages($pdo);

            json_response(201, [
                'ok'            => true,
                'created'       => format_messages_payload([$created], $currentPseudo)[0],
                'limit'         => $limit,
                'totalCount'    => $totalCount,
                'currentPseudo' => $currentPseudo,
                'serverTime'    => date('H:i:s'),
                'messages'      => format_messages_payload($messages, $currentPseudo),
            ]);
        } catch (Throwable $e) {
            error_log('[TP03 Chat API] Erreur insertion message : ' . $e->getMessage());
            json_response(500, [
                'ok'    => false,
                'error' => 'Une erreur interne est survenue lors de l\'enregistrement du message.',
            ]);
        }
    }

    json_response(400, [
        'ok'    => false,
        'error' => 'Action non reconnue.',
    ]);
}

json_response(405, [
    'ok'    => false,
    'error' => 'Méthode HTTP non autorisée.',
]);
