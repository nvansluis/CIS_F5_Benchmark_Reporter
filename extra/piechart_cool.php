<?php
declare(strict_types=1);

/********************************************************************
piechart_cool.php - neon "cockpit gauge" pie chart for CIS F5 Benchmark Reports

Same interface as piechart.php: 200x200 transparent PNG, same input
  ?c=<correct %>&e=<exceptions %>&i=<incorrect %>

Version: 1.1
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

const SIZE = 200;                  // output size in pixels
const S = 3;                       // supersampling factor (rendered at 600x600, scaled down)
const CANVAS = SIZE * S;
const CX = 100.0;
const CY = 100.0;
const FONT = __DIR__ . '/fonts/LibraSans-Bold.ttf';
const ROUNDING_TOLERANCE = 2;      // percentage points that green may absorb (e.g. 33+33+33 = 99)

// Server-side cache of rendered PNGs. Ideally point this at a folder outside the web root.
const CACHE_DIR = __DIR__ . '/cache';
const CACHE_VERSION = 1;           // bump after changing the design: old files are then ignored
const BROWSER_MAX_AGE = 86400;     // seconds that browsers/proxies may keep the image

// Performance
const MAGICK_THREADS = 0;          // 0 = ImageMagick default. In Docker, set this to the CPU quota (e.g. 4)
const LOG_TIMING = false;          // true: log the render time of every cache miss to the error log

const TEXT_DIM = '#8fa0c4';
const TEXT_SOFT = '#c6d2ee';

// [main colour, highlight, shadow]
const GREEN = ['#2ee59d', '#b9ffe2', '#12805a'];
const ORANGE = ['#ffb02e', '#ffe3a8', '#9a5f00'];
const RED = ['#ff4d5e', '#ffc0c6', '#8f1d2c'];

/** Reads a GET parameter as an integer percentage (0-100), or null if missing/invalid. */
function percent_param(string $key): ?int
{
    $raw = $_GET[$key] ?? null;
    if (!is_string($raw)) {
        return null;
    }
    $value = filter_var($raw, FILTER_VALIDATE_INT);
    return $value === false ? null : max(0, min(100, $value));
}

/** Scale a coordinate from the 200x200 design space to the supersampled canvas. */
function k(float $v): float
{
    return $v * S;
}

function new_layer(): Imagick
{
    $layer = new Imagick();
    $layer->newImage(CANVAS, CANVAS, new ImagickPixel('transparent'));
    $layer->setImageFormat('png');
    return $layer;
}

/** White disc on a transparent layer, used as a mask (DSTIN). */
function disc_mask(float $radius): Imagick
{
    $mask = new_layer();
    $d = new ImagickDraw();
    $d->setFillColor('white');
    $d->setStrokeColor('none');
    $d->circle(k(CX), k(CY), k(CX + $radius), k(CY));
    $mask->drawImage($d);
    return $mask;
}

function arc_at(ImagickDraw $d, float $radius, float $from, float $to): void
{
    $d->arc(k(CX - $radius), k(CY - $radius), k(CX + $radius), k(CY + $radius), $from, $to);
}

/**
 * Gaussian blur on a copy of the layer, done at final (1x) resolution and scaled back up.
 * A soft glow doesn't need the supersampled resolution, and this is >10x faster than
 * blurring the full 600x600 layer. $sigma is in design units (the 200x200 space).
 */
function soft_blur(Imagick $layer, float $sigma): Imagick
{
    $copy = clone $layer;
    $copy->resizeImage(SIZE, SIZE, Imagick::FILTER_TRIANGLE, 1);
    $copy->blurImage(0, $sigma);
    $copy->resizeImage(CANVAS, CANVAS, Imagick::FILTER_TRIANGLE, 1);
    return $copy;
}

function text_width(Imagick $ref, string $text, float $size): float
{
    $d = new ImagickDraw();
    if (is_readable(FONT)) {
        $d->setFont(FONT);
    }
    $d->setFontSize(k($size));
    $metrics = $ref->queryFontMetrics($d, $text);
    return $metrics['textWidth'] / S;
}

function text_draw(): ImagickDraw
{
    $d = new ImagickDraw();
    if (is_readable(FONT)) {
        $d->setFont(FONT);
    }
    $d->setTextAntialias(true);
    $d->setStrokeColor('none');
    return $d;
}

/**
 * Sends a cached PNG (or a 304 if the browser already has it).
 * Returns false when there is no usable cache file.
 */
function serve_cached(string $file): bool
{
    $mtime = @filemtime($file);
    $size = @filesize($file);
    if ($mtime === false || $size === false || $size === 0) {
        return false;
    }

    $etag = '"' . md5(basename($file) . $mtime . $size) . '"';
    header('Cache-Control: public, max-age=' . BROWSER_MAX_AGE);
    header('ETag: ' . $etag);
    header('Last-Modified: ' . gmdate('D, d M Y H:i:s', $mtime) . ' GMT');

    $ifNoneMatch = str_replace('W/', '', trim($_SERVER['HTTP_IF_NONE_MATCH'] ?? ''));
    if ($ifNoneMatch === $etag) {
        http_response_code(304);
        return true;
    }

    header('Content-Type: image/png');
    header('Content-Length: ' . $size);
    return readfile($file) !== false;
}

/** Writes the PNG to the cache atomically (temp file + rename), so readers never see a half-written file. */
function store_cache(string $file, string $png): bool
{
    $dir = dirname($file);
    if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
        error_log("piechart_cool.php: cannot create cache dir $dir");
        return false;
    }
    $tmp = @tempnam($dir, 'tmp_');
    if ($tmp === false) {
        error_log("piechart_cool.php: cannot write to cache dir $dir");
        return false;
    }
    if (file_put_contents($tmp, $png) === false || !chmod($tmp, 0644) || !rename($tmp, $file)) {
        @unlink($tmp);
        error_log("piechart_cool.php: cannot store $file");
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------
$c = percent_param('c');
$e = percent_param('e');
$i = percent_param('i');

$valid = false;
$cats = []; // [palette, percentage]

if ($c === null || $e === null || $i === null) {
    error_log('piechart_cool.php: missing or invalid parameter(s) c/e/i');
} elseif ($c + $e + $i > 100) {
    error_log("piechart_cool.php: total above 100 (c=$c, e=$e, i=$i)");
} else {
    $valid = true;
    // Small gap: assume rounding, give the remainder to green.
    // Larger gap: leave it unfilled, so the chart doesn't claim more than the data says.
    $gap = 100 - ($c + $e + $i);
    $cEff = $gap <= ROUNDING_TOLERANCE ? $c + $gap : $c;
    $cats = [[GREEN, $cEff], [ORANGE, $e], [RED, $i]];
}

// ---------------------------------------------------------------------
// Cache lookup: the key is built from validated integers only, never from raw input
// ---------------------------------------------------------------------
$cacheFile = CACHE_DIR . '/' . ($valid
    ? sprintf('v%d_%d_%d_%d.png', CACHE_VERSION, $c, $e, $i)
    : sprintf('v%d_na.png', CACHE_VERSION));

if (serve_cached($cacheFile)) {
    exit;
}

try {
    $started = microtime(true);
    if (MAGICK_THREADS > 0) {
        // Must run before any other Imagick call. Inside a container ImageMagick sees all
        // host cores and can start far more threads than the container may actually use.
        Imagick::setResourceLimit(Imagick::RESOURCETYPE_THREAD, MAGICK_THREADS);
    }

    $R = 80.0;  // radius of the segment ring
    $W = 12.0;  // width of the segment ring
    $mask = disc_mask(98.0);

    // ---- base disc -------------------------------------------------------
    // The gradient has no alpha channel of its own, so it goes onto a transparent
    // layer first; otherwise the mask cannot cut the corners out.
    $gradient = new Imagick();
    $gradient->newPseudoImage(CANVAS, CANVAS, 'radial-gradient:#2c3656-#080a11');
    $img = new_layer();
    $img->compositeImage($gradient, Imagick::COMPOSITE_OVER, 0, 0);
    $img->compositeImage($mask, Imagick::COMPOSITE_DSTIN, 0, 0);
    $gradient->clear();

    // ---- track ring ------------------------------------------------------
    $d = new ImagickDraw();
    $d->setFillColor('none');
    $d->setStrokeColor('rgba(255,255,255,0.07)');
    $d->setStrokeWidth(k($W));
    arc_at($d, $R, 0, 360);
    $d->setStrokeColor('rgba(0,0,0,0.35)');
    $d->setStrokeWidth(k(1));
    arc_at($d, $R - $W / 2 - 0.5, 0, 360);
    $d->setStrokeColor('rgba(255,255,255,0.10)');
    arc_at($d, $R + $W / 2 + 0.5, 0, 360);
    $img->drawImage($d);

    // ---- segments (own layer, so it can be blurred into a glow) ---------
    $seg = new_layer();
    if ($valid) {
        $total = 0;
        $visible = 0;
        foreach ($cats as [, $pct]) {
            $total += $pct;
            $visible += $pct > 0 ? 1 : 0;
        }
        $fullRing = $visible === 1 && $total >= 100;

        $angle = 270.0; // start at the top
        foreach ($cats as [$pal, $pct]) {
            if ($pct <= 0) {
                continue;
            }
            $deg = $pct * 3.6;
            $from = $angle;
            $to = $angle + $deg;
            $angle = $to;
            if (!$fullRing) {
                $g = min(3.2, $deg * 0.4); // small gap between segments
                $from += $g / 2;
                $to -= $g / 2;
            }

            $d = new ImagickDraw();
            $d->setFillColor('none');
            $d->setStrokeColor($pal[2]);            // shadow / outline
            $d->setStrokeWidth(k($W));
            arc_at($d, $R, $from, $to);
            $d->setStrokeColor($pal[0]);            // main colour
            $d->setStrokeWidth(k($W - 3));
            arc_at($d, $R, $from, $to);
            $d->setStrokeColor($pal[1]);            // thin highlight on the outer edge
            $d->setStrokeOpacity(0.75);
            $d->setStrokeWidth(k(1.6));
            arc_at($d, $R + $W / 2 - 2.2, $from, $to);
            $seg->drawImage($d);
        }
    } else {
        // n/a: dashed ring
        $d = new ImagickDraw();
        $d->setFillColor('none');
        $d->setStrokeColor('rgba(143,160,196,0.35)');
        $d->setStrokeWidth(k(3));
        $d->setStrokeDashArray([k(3), k(5)]);
        arc_at($d, $R, 0, 360);
        $img->drawImage($d);
    }

    // Glow: a wide and a tight blur of the segments, clipped to the disc
    foreach ([9.0, 3.2] as $sigma) {
        $glow = soft_blur($seg, $sigma);
        $glow->compositeImage($mask, Imagick::COMPOSITE_DSTIN, 0, 0);
        $img->compositeImage($glow, Imagick::COMPOSITE_SCREEN, 0, 0);
        $glow->clear();
    }
    $img->compositeImage($seg, Imagick::COMPOSITE_OVER, 0, 0);

    // ---- tick ring: one tick per percent, major tick every 10 -----------
    $bounds = [];
    $acc = 0;
    foreach ($cats as [$pal, $pct]) {
        $acc += $pct;
        $bounds[] = [$acc, $pal[0]];
    }
    $d = new ImagickDraw();
    for ($t = 0; $t < 100; $t++) {
        $ang = deg2rad(270 + $t * 3.6 + 1.8);
        $major = $t % 10 === 0;
        $r0 = 63.0;
        $r1 = $major ? 69.5 : 67.0;

        $col = null;
        foreach ($bounds as [$limit, $tickColor]) {
            if ($t < $limit) {
                $col = $tickColor;
                break;
            }
        }
        if ($col !== null) {
            $d->setStrokeColor($col);
            $d->setStrokeOpacity($major ? 0.95 : 0.6);
        } else {
            $d->setStrokeColor(TEXT_DIM);
            $d->setStrokeOpacity($major ? 0.35 : 0.16);
        }
        $d->setStrokeWidth(k($major ? 1.5 : 1.0));
        $d->line(
            k(CX + $r0 * cos($ang)), k(CY + $r0 * sin($ang)),
            k(CX + $r1 * cos($ang)), k(CY + $r1 * sin($ang))
        );
    }
    $img->drawImage($d);

    // ---- soft gloss on the upper half ------------------------------------
    $sheen = new Imagick();
    $sheen->newPseudoImage(CANVAS, CANVAS, 'gradient:#ffffff24-#ffffff00');
    $sheenMask = new_layer();
    $d = new ImagickDraw();
    $d->setFillColor('white');
    $d->setStrokeColor('none');
    $d->ellipse(k(CX), k(CY - 54), k(70), k(36), 0, 360);
    $sheenMask->drawImage($d);
    $sheenBlur = soft_blur($sheenMask, 7);
    $sheen->compositeImage($sheenBlur, Imagick::COMPOSITE_DSTIN, 0, 0);
    $sheen->compositeImage($mask, Imagick::COMPOSITE_DSTIN, 0, 0);
    $img->compositeImage($sheen, Imagick::COMPOSITE_OVER, 0, 0);

    // ---- rim ---------------------------------------------------------------
    $d = new ImagickDraw();
    $d->setFillColor('none');
    $d->setStrokeColor('rgba(255,255,255,0.30)');
    $d->setStrokeWidth(k(1.2));
    arc_at($d, 97.0, 0, 360);
    $d->setStrokeColor('rgba(0,0,0,0.55)');
    $d->setStrokeWidth(k(1.0));
    arc_at($d, 95.4, 0, 360);
    $img->drawImage($d);

    // ---- "SCORE" label ------------------------------------------------------
    $d = text_draw();
    $d->setFillColor(TEXT_DIM);
    $d->setTextAlignment(Imagick::ALIGN_CENTER);
    $d->setTextKerning(k(2.4));
    $d->setFontSize(k(10.5));
    $d->annotation(k(CX + 1.2), k(67), 'SCORE');
    $img->drawImage($d);

    // ---- big number (+ glow) ------------------------------------------------
    $label = $valid ? (string) $c : 'N/A';
    $numSize = $valid ? (strlen($label) < 3 ? 52.0 : 44.0) : 34.0;
    $pctSize = 24.0;
    $baseY = $valid ? 118.0 : 112.0;
    $capH = 0.73 * $numSize;

    $wNum = text_width($img, $label, $numSize);
    $wPct = $valid ? text_width($img, '%', $pctSize) : 0.0;
    $gapPct = $valid ? 2.0 : 0.0;
    $x0 = CX - ($wNum + $gapPct + $wPct) / 2; // centre number and % as one group

    $drawNumber = function (Imagick $target, string $fill, string $pctFill) use (
        $label, $numSize, $pctSize, $baseY, $capH, $x0, $wNum, $gapPct, $valid
    ): void {
        $d = text_draw();
        $d->setTextAlignment(Imagick::ALIGN_LEFT);
        $d->setFillColor($fill);
        $d->setFontSize(k($numSize));
        $d->annotation(k($x0), k($baseY), $label);
        if ($valid) {
            $d->setFillColor($pctFill);
            $d->setFontSize(k($pctSize));
            $d->annotation(k($x0 + $wNum + $gapPct), k($baseY - $capH + 17), '%');
        }
        $target->drawImage($d);
    };

    $glowColor = $valid ? GREEN[0] : TEXT_DIM;
    $textLayer = new_layer();
    $drawNumber($textLayer, $glowColor, $glowColor);
    $textGlow = soft_blur($textLayer, 5);
    $img->compositeImage($textGlow, Imagick::COMPOSITE_SCREEN, 0, 0);
    $drawNumber($img, '#ffffff', TEXT_SOFT);

    // ---- legend: correct / exceptions / incorrect ----------------------------
    if ($valid) {
        $items = [[GREEN[0], (string) $c], [ORANGE[0], (string) $e], [RED[0], (string) $i]];
        $dot = 3.2;
        $pad = 3.0;
        $sep = 9.0;

        $widths = [];
        $sum = $sep * 2;
        foreach ($items as [, $text]) {
            $w = text_width($img, $text, 11.0);
            $widths[] = $w;
            $sum += $dot * 2 + $pad + $w;
        }

        $x = CX - $sum / 2;
        $d = text_draw();
        $d->setFontSize(k(11));
        $d->setTextAlignment(Imagick::ALIGN_LEFT);
        foreach ($items as $n => [$color, $text]) {
            $d->setFillColor($color);
            $d->circle(k($x + $dot), k(139.2), k($x + $dot), k(139.2 + $dot));
            $d->setFillColor(TEXT_SOFT);
            $d->annotation(k($x + $dot * 2 + $pad), k(143), $text);
            $x += $dot * 2 + $pad + $widths[$n] + $sep;
        }
        $img->drawImage($d);
    }

    // ---- downsample (anti-aliasing) and output --------------------------------
    $img->resizeImage(SIZE, SIZE, Imagick::FILTER_LANCZOS, 1);
    $img->setImageFormat('png');
    $img->stripImage();

    // Output is fully determined by the query string: store it, then serve it from the cache.
    // If storing fails (e.g. folder not writable) the freshly rendered image is sent directly.
    $png = $img->getImageBlob();
    if (!store_cache($cacheFile, $png) || !serve_cached($cacheFile)) {
        header('Content-Type: image/png');
        header('Cache-Control: public, max-age=' . BROWSER_MAX_AGE);
        echo $png;
    }
    if (LOG_TIMING) {
        error_log(sprintf('piechart_cool.php: rendered %s in %.0f ms', basename($cacheFile), (microtime(true) - $started) * 1000));
    }
} catch (Exception $ex) {
    http_response_code(500);
    error_log('piechart_cool.php: ' . $ex->getMessage());
}
