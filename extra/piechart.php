<?php
declare(strict_types=1);

/********************************************************************
piechart.php - creates pie chart for CIS F5 Benchmark Reports

Version: 0.4
Last Modified: 28 November 2026
Author: Niels van Sluis

This Sample Software provided by the author is for illustrative
purposes only which provides customers with programming information
regarding the products. This software is supplied "AS IS" without any
warranties and support.

The author assumes no responsibility or liability for the use of the
software, conveys no license or title under any patent, copyright, or
mask work right to the product.

The author reserves the right to make changes in the software without
notification. The author also make no representation or warranty that
such application will be suitable for the specified use without
further testing or modification.
********************************************************************/

const SIZE = 200;
const FONT = __DIR__ . '/fonts/LibraSans-Bold.ttf';
const ROUNDING_TOLERANCE = 2; // percentage points that green may absorb (e.g. 33+33+33 = 99)

/** Reads a GET parameter as an integer percentage (0-100), or null if missing/invalid. */
function percent_param(string $key): ?int
{
    $value = filter_input(INPUT_GET, $key, FILTER_VALIDATE_INT);
    return ($value === null || $value === false) ? null : max(0, min(100, $value));
}

$c = percent_param('c');
$e = percent_param('e');
$i = percent_param('i');

$segments = [];   // colour => degrees; anything not drawn stays grey
$label = 'n/a';   // text shown in the centre
$correct = null;

if ($c === null || $e === null || $i === null) {
    error_log('piechart.php: missing or invalid parameter(s) c/e/i');
} elseif ($c + $e + $i > 100) {
    error_log("piechart.php: total above 100 (c=$c, e=$e, i=$i)");
} else {
    $correct = $c;
    $label = (string) $c;
    $segments = [
        'Green'  => $c * 3.6,
        'Orange' => $e * 3.6,
        'red'    => $i * 3.6,
    ];

    // Small gap: assume rounding, give the remainder to green.
    // Larger gap: leave it grey, so the chart doesn't claim more than the data says.
    if (100 - ($c + $e + $i) <= ROUNDING_TOLERANCE) {
        $segments['Green'] = 360.0 - $segments['Orange'] - $segments['red'];
    }
}

try {
    $draw = new ImagickDraw();
    $draw->setStrokeAntialias(true);
    $draw->setTextAntialias(true);

    // Background circle (also the grey of any undrawn part of the ring)
    $draw->setStrokeColor('Black');
    $draw->setFillColor('#eeeeee');
    $draw->setStrokeWidth(1);
    $draw->arc(3, 3, 197, 197, 0, 360);

    // Pie segments (start at 270 degrees = top), zero-sized segments are skipped.
    // No fill: arc() closes its path with a chord and would otherwise paint a
    // grey area over previously drawn segments (visible as a white triangle).
    $draw->setFillColor('none');
    $draw->setStrokeWidth(22);
    $angle = 270.0;
    foreach ($segments as $color => $degrees) {
        if ($degrees <= 0) {
            continue;
        }
        $end = $angle + $degrees;
        $draw->setStrokeColor($color);
        $draw->arc(15, 15, 185, 185, $angle, $end);
        $angle = $end;
    }

    // Inner circle
    $draw->setStrokeColor('Black');
    $draw->setFillColor('#333333');
    $draw->setStrokeWidth(1);
    $draw->arc(27, 27, 173, 173, 0, 360);

    // Score text
    $draw->setFont(FONT);
    $draw->setStrokeColor('#eee');
    $draw->setFillColor('#fff');
    $draw->setFontSize(30);
    $draw->annotation(57, 70, 'Score');

    if ($correct === null) {
        $draw->setFontSize(50);
        $draw->annotation(62, 125, $label);
    } else {
        // [score size, score x, score y, % size, % x, % y]
        if ($correct <= 1) {
            $layout = [80, 63, 135, 40, 100, 108];
        } elseif ($correct < 100) {
            $layout = [80, 43, 135, 40, 130, 108];
        } else {
            $layout = [55, 40, 125, 30, 132, 108];
        }
        [$scoreSize, $scoreX, $scoreY, $pctSize, $pctX, $pctY] = $layout;

        $draw->setFontSize($scoreSize);
        $draw->annotation($scoreX, $scoreY, $label);
        $draw->setFontSize($pctSize);
        $draw->annotation($pctX, $pctY, '%');
    }

    // Render
    $image = new Imagick();
    $image->newImage(SIZE, SIZE, new ImagickPixel('transparent'));
    $image->setImageFormat('png');
    $image->drawImage($draw);

    // Output is fully determined by the query string, so it can be cached
    header('Content-Type: image/png');
    header('Cache-Control: public, max-age=86400');
    echo $image->getImageBlob();
} catch (ImagickException $ex) {
    http_response_code(500);
    error_log('piechart.php: ' . $ex->getMessage());
}
