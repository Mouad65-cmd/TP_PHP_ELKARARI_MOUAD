<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/captcha.php';

start_secure_session();

$requestedMode = null;
if (isset($_GET['mode']) && in_array($_GET['mode'], [CAPTCHA_MODE_ALNUM, CAPTCHA_MODE_MATH], true)) {
    $requestedMode = (string) $_GET['mode'];
}

$shouldRefresh = isset($_GET['refresh']) && $_GET['refresh'] === '1';
$captcha = $shouldRefresh
    ? generate_captcha($requestedMode)
    : get_captcha($requestedMode);

$text = $captcha['display'];
$mode = $captcha['mode'];

$width = 240;
$height = 72;

$image = imagecreatetruecolor($width, $height);
if ($image === false) {
    http_response_code(500);
    exit('Erreur de génération d\'image.');
}

// Fond clair légèrement teinté
$bgColor = imagecolorallocate($image, random_int(238, 248), random_int(242, 250), random_int(248, 255));
imagefilledrectangle($image, 0, 0, $width - 1, $height - 1, $bgColor);

// Lignes de bruit aléatoires
for ($i = 0; $i < 7; $i++) {
    $lineColor = imagecolorallocate(
        $image,
        random_int(150, 210),
        random_int(160, 215),
        random_int(180, 225)
    );
    imageline(
        $image,
        random_int(0, $width),
        random_int(0, $height),
        random_int(0, $width),
        random_int(0, $height),
        $lineColor
    );
}

// Points de bruit aléatoires
for ($i = 0; $i < 180; $i++) {
    $dotColor = imagecolorallocate(
        $image,
        random_int(130, 200),
        random_int(130, 200),
        random_int(150, 210)
    );
    imagesetpixel($image, random_int(0, $width - 1), random_int(0, $height - 1), $dotColor);
}

// Recherche d'une police TrueType système (fallback sur imagestring si absente)
$fontCandidates = [
    'C:/Windows/Fonts/consola.ttf',
    'C:/Windows/Fonts/arial.ttf',
    '/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf',
    '/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf',
];
$fontPath = null;
foreach ($fontCandidates as $candidate) {
    if (is_file($candidate)) {
        $fontPath = $candidate;
        break;
    }
}

$length = strlen($text);

if ($fontPath !== null && function_exists('imagettftext')) {
    $fontSize = $mode === CAPTCHA_MODE_MATH ? 20 : 22;
    $stepX = (int) floor(($width - 28) / max($length, 1));
    $startX = 16;

    for ($i = 0; $i < $length; $i++) {
        $char = $text[$i];
        $charColor = imagecolorallocate(
            $image,
            random_int(20, 75),
            random_int(30, 95),
            random_int(70, 150)
        );
        $angle = $mode === CAPTCHA_MODE_ALNUM ? random_int(-16, 16) : random_int(-6, 6);
        $x = $startX + ($i * $stepX);
        $y = random_int(42, 52);

        imagettftext($image, $fontSize, $angle, $x, $y, $charColor, $fontPath, $char);
    }
} else {
    $font = 5;
    $charWidth = imagefontwidth($font);
    $charHeight = imagefontheight($font);
    $spacing = (int) floor(($width - 24) / max($length, 1));
    $startX = 14;

    for ($i = 0; $i < $length; $i++) {
        $char = $text[$i];
        $charColor = imagecolorallocate(
            $image,
            random_int(20, 75),
            random_int(30, 95),
            random_int(70, 150)
        );
        $x = $startX + ($i * $spacing);
        $y = (int) (($height - $charHeight) / 2) + random_int(-8, 8);
        imagestring($image, $font, $x, $y, $char, $charColor);
    }
}

header('Content-Type: image/png');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: Thu, 01 Jan 1970 00:00:00 GMT');

imagepng($image);
imagedestroy($image);
