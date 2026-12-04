<?php
if (!defined('SEC1_APP')) {
    http_response_code(404);
    exit('Page Not Found');
}

function captcha_new_code(): string
{
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $code = '';
    $max = strlen($alphabet) - 1;
    for ($i = 0; $i < 6; $i++) {
        $code .= $alphabet[random_int(0, $max)];
    }
    return $code;
}

/**
 * Cache-busted URL for the CAPTCHA image. A fresh value is produced on every
 * page render, so the browser always requests a new image after every attempt.
 */
function captcha_image_src(): string
{
    return 'captcha.php?t=' . bin2hex(random_bytes(6));
}

/**
 * Generate a new CAPTCHA image and store the answer in the session.
 * The answer is compared case-insensitively and is consumed after every attempt.
 */
function captcha_send_image(): void
{
    $code = captcha_new_code();
    $_SESSION['captcha_answer'] = strtolower($code);
    $_SESSION['captcha_created'] = time();

    $width = 220;
    $height = 70;
    $image = imagecreatetruecolor($width, $height);

    $bg = imagecolorallocate($image, 244, 248, 252);
    imagefilledrectangle($image, 0, 0, $width, $height, $bg);

    $palette = [
        imagecolorallocate($image, 15, 61, 92),
        imagecolorallocate($image, 24, 90, 120),
        imagecolorallocate($image, 12, 45, 70),
        imagecolorallocate($image, 40, 100, 80),
        imagecolorallocate($image, 90, 40, 70),
    ];

    // Noise lines
    for ($i = 0; $i < 8; $i++) {
        $color = $palette[array_rand($palette)];
        imageline(
            $image,
            random_int(0, $width),
            random_int(0, $height),
            random_int(0, $width),
            random_int(0, $height),
            $color
        );
    }

    // Distorted characters
    $x = 12;
    for ($i = 0; $i < strlen($code); $i++) {
        $char = $code[$i];
        $charImage = imagecreatetruecolor(26, 38);
        $charBg = imagecolorallocate($charImage, 244, 248, 252);
        imagefilledrectangle($charImage, 0, 0, 26, 38, $charBg);

        $color = $palette[array_rand($palette)];
        imagestring($charImage, 5, 4, 10, $char, $color);

        $rotated = imagerotate($charImage, random_int(-22, 22), $charBg);
        imagecopy($image, $rotated, $x, random_int(8, 24), 0, 0, imagesx($rotated), imagesy($rotated));

        imagedestroy($rotated);
        imagedestroy($charImage);
        $x += 32;
    }

    // Noise dots
    for ($i = 0; $i < 140; $i++) {
        $color = $palette[array_rand($palette)];
        imagesetpixel($image, random_int(0, $width - 1), random_int(0, $height - 1), $color);
    }

    header('Content-Type: image/png');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    imagepng($image);
    imagedestroy($image);
    exit;
}

function captcha_verify(string $input): bool
{
    $expected = $_SESSION['captcha_answer'] ?? null;
    unset($_SESSION['captcha_answer'], $_SESSION['captcha_created']);

    if (!is_string($expected) || $expected === '') {
        return false;
    }

    return hash_equals($expected, strtolower(trim($input)));
}
