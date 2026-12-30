<?php

declare(strict_types=1);

namespace Doxa\Guard;

use Psr\Http\Message\ServerRequestInterface;

/*
 * What a request carries: a sign-in form, an order, a payment, a webhook. The guard reads it inside the app itself and
 * looks for attacks. Nothing of it is kept or sent but the short piece of text that gave an attack away, with secrets, numbers
 * and email addresses hidden: see shown().
 *
 * People write freely in forms, so this has a list of its own, stricter than the one for addresses. And a match here
 * refuses only that request, and never starts a ban: a payment company's webhook repeats what its customers typed, so
 * banning its address over one of them would stop every payment. The same as src/guard/body.ts of the main guard.
 */

/** How much of a request is read, and how much of the text in it is looked through. */
const MAX_READ = 1_048_576;
const MAX_TEXT = 262_144;
/** Between two readings of the same request: its end followed by its start must not read as an attack, as "or" before "1=1" does. */
const APART = "\nx\n";

/** The headers of a part of an upload, as browsers write them. To PHP a header ends at a zero byte. */
const PART_HEADERS = '~^[\w-]++:[^\x00-\x08\x0A-\x1F]*+(?:\r\n[\w-]++:[^\x00-\x08\x0A-\x1F]*+)*+\z~';

/** The attack in the text a request carries, if any. It is read as it came, without its JSON escapes, and as a form. */
function body_pattern(string $text, array $patterns = BODY_PATTERNS): ?string
{
    return body_attack($text, $patterns)[0] ?? null;
}

/** @return array{0: string, 1: ?string}|null the same, with the piece of text that gives the attack away */
function body_attack(string $text, array $patterns = BODY_PATTERNS): ?array
{
    return first_attack($patterns, ...array_unique(array_map(fold(...), readings($text))));
}

/** The ways an app may read what was sent: as it came, without its JSON escapes, and as a form. @return array<string> each of them once */
function readings(string $text): array
{
    $raw = utf8(substr($text, 0, MAX_TEXT * 4)); // no character is longer than 4 bytes
    if (strlen($raw) > MAX_TEXT && preg_match('~^(?:.{1024}){' . intdiv(MAX_TEXT, 1024) . '}~us', $raw, $m)) {
        $raw = $m[0];
    }
    $plain = str_contains($raw, '\\') ? unescape_json($raw) : $raw;
    $form = strpbrk($plain, '%+') !== false ? decode_all($plain) : $plain;
    return array_unique([$raw, $plain, $form]);
}

/** Undo JSON's escapes, so an attack can't hide as \u003cscript. What isn't an escape stays as it is. */
function unescape_json(string $s): string
{
    $one = static fn (array $m): string => isset($m[2]) ? (str_contains('"\\/', $m[2]) ? $m[2] : ' ') : utf8_char((int) hexdec($m[1]));
    return preg_replace_callback('~\\\\(?:u([0-9a-f]{4})|(["\\\\/bfnrt]))~i', $one, $s) ?? throw new \RuntimeException('reading JSON: ' . preg_last_error_msg());
}

/** The character with this 16-bit number. Half of a pair is U+FFFD: only its not being ASCII matters here. */
function utf8_char(int $n): string
{
    return match (true) {
        $n < 0x80 => chr($n),
        $n < 0x800 => chr(0xC0 | $n >> 6) . chr(0x80 | $n & 0x3F),
        $n >= 0xD800 && $n < 0xE000 => "\u{FFFD}",
        default => chr(0xE0 | $n >> 12) . chr(0x80 | $n >> 6 & 0x3F) . chr(0x80 | $n & 0x3F),
    };
}

/** The text in the bytes of a request, or '' when it carries none, such as an image. */
function body_text(string $bytes, string $type = ''): string
{
    if (preg_match('~^\s*multipart/~i', $type)) {
        $boundary = clear_boundary($type);
        if ($boundary !== null) {
            return multipart_text($bytes, $boundary);
        }
        $inside = implode(array_map(undone(...), preg_split('~[\r\n][ \t]{0,16}--~', $bytes) ?: []));
        $whole = is_text($bytes) ? body_text($bytes, str_ireplace('multipart', 'text', $type)) : in_doubt($bytes);
        return substr($inside, 0, intdiv(MAX_TEXT, 2)) . "\n" . preg_replace('~[\r\n][ \t]{0,16}--~', "&\n--", $whole); // a field ends as in any form
    }
    $mark = substr($bytes, 0, 2);
    $says = preg_match('~charset\s*=\s*"?([\w-]+)~i', $type, $m) && preg_match('~^utf-?16(le|be)?$~iD', $m[1], $m) ? strtolower($m[1] ?? 'le') : null;
    $wide = $mark === "\xFF\xFE" ? 'le' : ($mark === "\xFE\xFF" ? 'be' : $says);
    if ($wide !== null) {
        $out = '';
        foreach (strlen($bytes) < 2 ? [] : unpack($wide === 'be' ? 'n*' : 'v*', substr($bytes, 0, min(MAX_TEXT, strlen($bytes) & ~1))) as $n) {
            $out .= utf8_char($n);
        }
        // The label may be a lie, and an app that doesn't look at it reads the text all the same: so both are judged.
        return $out . APART . str_replace("\0", '', substr($bytes, 0, intdiv(MAX_TEXT, 2)));
    }
    // Judged by what it is, not only by what it says it is: many apps parse JSON whatever the content type.
    return is_text($bytes) || preg_match('~form-urlencoded|json|xml|text/~i', $type) ? substr($bytes, 0, MAX_TEXT) : '';
}

/** Whether these bytes look like text: no control bytes at their start. */
function is_text(string $bytes): bool
{
    return !preg_match('~[\x00-\x08\x0E-\x1A\x1C-\x1F]~', substr($bytes, 0, 512));
}

/** Longer stretches of plain characters. Packed and binary bytes have next to none. */
function readable(string $bytes, int $least = 12): string
{
    preg_match_all("~[\\t\\n\\r\\x20-\\x7E]{{$least},}~", $bytes, $m);
    return implode("\n", $m[0]);
}

/** The text in bytes that may be a file or a field. Random bytes of a large photo look like an attack by chance. */
function in_doubt(string $bytes): string
{
    return strlen($bytes) > 4_096 ? readable($bytes, 8) : str_replace("\0", '', $bytes);
}

/** The boundary of an upload, when every parser must read the same one from this content type. */
function clear_boundary(string $type): ?string
{
    if (!preg_match('~;\s*boundary=(?:"([^"\'\\\\]{1,256})"|([^\s;"\'\\\\,]{1,256}))\s*(?:;|\z)~i', $type, $m, PREG_OFFSET_CAPTURE)) {
        return null;
    }
    $value = $m[2][0] ?? $m[1][0];
    // Browsers have the word in the value itself: ----WebKitFormBoundary...
    $twice = preg_match('~boundary[\s*=]~i', $value) || stripos(substr_replace($type, '', $m[0][1], strlen($m[0][0])), 'boundary') !== false;
    return $twice ? null : $value;
}

/**
 * Whether every parser must take a part with these headers for a file: one plain Content-Disposition with a file name,
 * and one Content-Type. Some go by the first, some by the second; browsers send both. PHP takes ' for a quote as well.
 */
function is_file_part(string $head): bool
{
    $about = static fn (string $what): array => array_values(array_filter(explode("\r\n", $head), static fn (string $l): bool => stripos($l, $what) !== false));
    $lines = $about('content-disposition');
    if (count($lines) !== 1 || strlen($lines[0]) > 1_024 || !preg_match('/^content-disposition:\s*[\w-]+\s*(;\s*([\w*-]+=("[^"\\\\]*"|[\w!#$%&*+.^`|~-]+)|filename\*=[\w!#$%&*+.^`|~-]*\'[\w!#$%&\'*+.^`|~-]*)\s*)*\z/i', $lines[0])) {
        return false;
    }
    $types = $about('content-type');
    if (count($types) !== 1 || !preg_match('~^content-type:[ \t]*[\w.+-]+/[\w.+-]+[ \t]*(;|\z)~i', $types[0])) {
        return false;
    }
    preg_match_all('~;\s*([\w*-]+)=("[^"]*"|[^\s;]+)~', $lines[0], $all, PREG_SET_ORDER);
    $plain = false; // filename* alone is unknown to some
    foreach ($all as [, $name, $value]) {
        $name = strtolower($name);
        if (!str_starts_with($name, 'filename')) {
            continue;
        }
        // One that is blank, in pieces, or coded in a way that isn't valid or may come to nothing, is no name to some parsers.
        $good = ['filename' => '~^(?!.*=\?)"?[^"]*[^\s"]~', 'filename*' => '~^utf-8\'[\w-]*\'(%[0-9a-f]{2}|[^%\'"])+\z~i'][$name] ?? null;
        if ($good === null || !preg_match($good, $value)) {
            return false;
        }
        $plain = $plain || $name === 'filename';
    }
    return $plain;
}

/**
 * The text of an upload, without what is inside its files: that is the app's to judge, since a document may show code.
 * Parsers differ, and an attacker picks the one that suits, so only what all of them take for a file is left out. From
 * the first thing on that isn't as browsers write it, they may not even agree on where a part begins: then nothing is.
 */
function multipart_text(string $all, string $boundary): string
{
    $out = '';
    $line = "--$boundary";
    $regular = true;
    $end = -1; // of the headers of a part
    for ($at = 0; $at !== false && strlen($out) <= MAX_TEXT; $at = $next === false ? false : $next + strlen($line)) {
        $next = strpos($all, $line, $at);
        $part = substr($all, $at, ($next === false ? strlen($all) : $next) - $at);
        if ($at > 0 && preg_match('~^--\s*\z~', $part)) {
            $regular = false; // whatever comes after the end is not from a browser
            continue; // after a field that ends in a quote, the end would look like SQL
        }
        if ($end < $at) {
            $end = strpos($all, "\r\n\r\n", $at);
            $end = $end === false ? PHP_INT_MAX : $end;
        }
        $long = $end - $at; // the headers, from after the boundary
        $head = $long + 4 <= strlen($part) ? substr($part, strpos($part, "\r\n") + 2, max(0, $long - strpos($part, "\r\n") - 2)) : '';
        if ($at === 0) {
            $regular = $part === '' || $part === "\r\n";
        } elseif ($regular) {
            $before = $at - strlen($line); // where the boundary before this part begins: on a line of its own?
            $regular = ($before === 0 || substr($all, $before - 2, 2) === "\r\n") && str_starts_with($part, "\r\n")
                && preg_match(PART_HEADERS, $head) === 1;
        }
        $named = stripos($head, 'content-disposition') !== false;
        if ($regular && $named && is_file_part($head)) {
            $out .= "$head\n";
        } elseif ($regular && !is_text($part) && stripos($part, 'content-disposition') === false) { // such as a picture beside its description
            $out .= readable($part) . "\n";
        } else {
            $out .= undone($part); // first, so that a long part can't push it past the end
            // It may be a file after all, such as one named my \"best\" photo.png: those have zero bytes, and by chance anything.
            $doubt = $named ? stripos($head, 'filename') !== false && !is_text(substr($part, $long + 4)) : !is_text($part);
            $field = (string) preg_replace('~\r\n\z~', '', $part);
            $out .= ($doubt ? "$head\n" . in_doubt($field) : ($named ? $field : str_replace("\0", '', $field))) . "&\n"; // a field ends as in any form
        }
    }
    return substr($out, 0, MAX_TEXT);
}

/** What a part says is encoded, as text. Some parsers let its headers end with bare line ends. */
function undone(string $part): string
{
    $strict = strpos($part, "\r\n\r\n");
    $loose = preg_match('~\r?\n\r?\n~', $part, $m, PREG_OFFSET_CAPTURE) ? $m[0][1] + strlen($m[0][0]) : 0;
    $out = '';
    foreach (array_unique([$strict === false ? 0 : $strict + 4, $loose]) as $start) {
        $value = unwrapped(substr($part, 0, $start), substr($part, $start));
        $out .= $value === '' ? '' : preg_replace('~\r\n\z~', '', $value) . "&\n";
    }
    return $out;
}

/** A field sent as base64 or quoted-printable, which some parsers undo. */
function unwrapped(string $head, string $value): string
{
    if (!preg_match('~content-transfer-encoding\s*:\s*(base64|quoted-printable)~i', $head, $m)) {
        return '';
    }
    $value = substr($value, 0, intdiv(MAX_TEXT, 2));
    $name = stripos($head, 'method') === false ? '' : '_method='; // a field that asks for another method is found by its name
    if (strtolower($m[1]) === 'base64') {
        // Some parsers stop at the = that ends it, and others read on.
        $ways = array_unique([substr($value, 0, strcspn($value, '=')), $value]);
        return implode("&\n", array_map(static fn (string $v): string => $name . base64_decode((string) preg_replace('~[^A-Za-z0-9+/]~', '', $v)), $ways));
    }
    return $name . unquoted($value);
}

/** Undo quoted-printable. */
function unquoted(string $value): string
{
    return (string) preg_replace_callback('~=([0-9a-f]{2})~i', static fn (array $m): string => (string) hex2bin($m[1]), (string) preg_replace('~=\r?\n~', '', $value));
}

/** Fields that something has parsed already, as JSON. No more than about $room characters of them. */
function fields_text(mixed $fields, int $room = MAX_TEXT, int $deep = 0): string
{
    if ($fields instanceof \stdClass) {
        $fields = (array) $fields;
    }
    if (!is_array($fields)) {
        return is_scalar($fields) ? to_json(is_string($fields) ? substr($fields, 0, $room) : $fields) : 'null';
    }
    $list = array_is_list($fields);
    $out = '';
    foreach ($fields as $name => $value) {
        if (strlen($out) >= $room || $deep > 64) {
            break;
        }
        $out .= ($out === '' ? '' : ',') . ($list ? '' : to_json(substr((string) $name, 0, $room)) . ':');
        $out .= fields_text($value, max(0, $room - strlen($out)), $deep + 1);
    }
    return $list ? "[$out]" : '{' . $out . '}';
}

/**
 * The text of a request that may be compressed. Some apps unpack it and others ignore that it says so, so it is judged
 * both ways: unpacked, and the readable stretches of it as it came. Packed bytes have none.
 */
function text_of(string $bytes, string $type, string $encoding): string
{
    $kind = strtolower(trim($encoding));
    if ($kind === '' || $kind === 'identity') {
        return body_text($bytes, $type);
    }
    $came = readable($bytes);
    $unpacked = unpack_body($bytes, $kind);
    return $unpacked === '' ? $came : substr(body_text($unpacked, $type), 0, MAX_TEXT - min(strlen($came), intdiv(MAX_TEXT, 4))) . ($came === '' ? '' : APART . $came);
}

/** What was compressed, up to MAX_READ of it; '' when it isn't packed the way it says, or in a way PHP can't unpack. */
function unpack_body(string $bytes, string $kind): string
{
    $zlib = unpacker($kind);
    $out = '';
    foreach ($zlib === null ? [] : str_split($bytes, 1_024) as $part) { // small, since each byte can become a thousand
        [$more, $goesOn] = unpack_part($zlib, $part);
        $out .= $more;
        if (!$goesOn || strlen($out) >= MAX_READ) {
            break;
        }
    }
    return substr($out, 0, MAX_READ);
}

function unpacker(string $kind): ?\InflateContext
{
    $window = ['gzip' => 31, 'x-gzip' => 31, 'deflate' => 15][$kind] ?? null; // as zlib counts: ZLIB_ENCODING_GZIP and _DEFLATE
    return $window === null || !function_exists('inflate_init') ? null : (inflate_init($window) ?: null);
}

/** @return array{0: string, 1: bool} what this part unpacks to, and whether there may be more after it */
function unpack_part(\InflateContext $zlib, string $part): array
{
    set_error_handler(static fn (): bool => true); // the app's own would hear of bytes that aren't packed the way they say
    try {
        $out = inflate_add($zlib, $part);
        return [(string) $out, $out !== false && inflate_get_status($zlib) !== ZLIB_STREAM_END];
    } finally {
        restore_error_handler();
    }
}

/**
 * Whether this may be a conversation, such as live audio, gRPC or lines of JSON, that never ends or waits for the app's
 * answer. With a length it isn't one, and forms and JSON are read whole by the app too, so for those the guard waits.
 */
function endless(string $type, bool $hasLength): bool
{
    if ($hasLength || trim($type) === '') {
        return false;
    }
    return !preg_match('~form-urlencoded|multipart|json|xml|text/~i', $type) || preg_match('~ndjson|json-?(seq|l)|jsonl|grpc|connect\+|event-stream~i', $type);
}

/** Whether there may be something to read, so that a request without anything is left alone. */
function carries_body(string $method, string $length, string $transfer): bool
{
    // Some servers pass on neither header for HTTP/2, so only a GET or HEAD is taken at its word.
    return (int) $length > 0 || $transfer !== '' || (trim($length) === '' && !in_array(strtoupper($method), ['GET', 'HEAD'], true));
}

/** Whether all of the request was here before the script began: PHP reads a POST to the end first, unless told not to. */
function php_has_read(): bool
{
    return ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ini_get('enable_post_data_reading');
}

/** Whether this is a form that PHP can parse by itself. */
function is_php_form(string $type): bool
{
    return in_array(strtolower(substr($type, 0, strcspn($type, ';, '))), ['multipart/form-data', 'application/x-www-form-urlencoded'], true);
}

/**
 * Up to MAX_READ bytes.
 *
 * @param callable $read fn(int $most): string|false, '' at the end
 * @param bool $once only what the first read gives: PHP can't stop waiting for the next one
 */
function read_up_to(callable $read, bool $once): string
{
    $all = '';
    try {
        do {
            $part = (string) $read(min(65_536, MAX_READ - strlen($all)));
            $all .= $part;
        } while (!$once && $part !== '' && strlen($all) < MAX_READ);
    } catch (\Throwable) {
        // Cut short: what did arrive is still judged.
    }
    return $all;
}

/**
 * Gives $each what is still to be read, in stretches of STEP, until it returns false.
 *
 * @param callable $read fn(int $most): string|false, '' at the end
 */
function read_on(callable $read, callable $each): void
{
    do {
        $part = $more = '';
        try {
            do {
                $more = (string) $read(STEP - strlen($part));
                $part .= $more;
            } while ($more !== '' && strlen($part) < STEP);
        } catch (\Throwable) {
            $more = ''; // cut short: what did arrive is still judged
        }
    } while ($part !== '' && $each($part) && $more !== '');
}

/** The text of what this request carries, in plain PHP: of its first MAX_READ bytes. */
function sent_text(): string
{
    return sent()->text();
}

/**
 * What this request carries, in plain PHP. PHP keeps what is read from php://input, so the app reads the same again. An
 * upload is not there: PHP has parsed it by then, so its fields and file names are taken from what it made of it.
 */
function sent(): Sent
{
    try {
        $method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $length = (string) ($_SERVER['CONTENT_LENGTH'] ?? $_SERVER['HTTP_CONTENT_LENGTH'] ?? '');
        if (!carries_body($method, $length, (string) ($_SERVER['HTTP_TRANSFER_ENCODING'] ?? ''))) {
            return new Sent();
        }
        $type = (string) ($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? '');
        $whole = php_has_read();
        if ($whole && ($_POST || $_FILES) && stripos($type, 'multipart/') === 0) {
            return new Sent($type, fields: [array_map(static fn (array $f): array => [$f['full_path'] ?? $f['name'] ?? '', $f['type'] ?? ''], $_FILES), $_POST], size: files_size($_FILES));
        }
        if (!$whole && is_php_form($type) && function_exists('request_parse_body')) {
            return new Sent(); // reading it here would leave the app's own request_parse_body() with nothing
        }
        $f = fopen('php://input', 'rb');
        if ($f === false) {
            return new Sent();
        }
        $read = static fn (int $n): string|false => fread($f, $n);
        $once = !$whole && endless($type, (int) $length > 0);
        $bytes = read_up_to($read, $once);
        $rest = $once || strlen($bytes) < MAX_READ ? null : static fn (callable $each) => read_on($read, $each);
        return new Sent($type, (string) ($_SERVER['HTTP_CONTENT_ENCODING'] ?? ''), $bytes, rest: $rest);
    } catch (\Throwable) {
        return new Sent(); // it can't be read here: the app will find the same
    }
}

/**
 * The text of what a PSR-7 request carries, of its first MAX_READ bytes, and the request to hand on: see psr_sent().
 *
 * @return array{0: ServerRequestInterface, 1: string}
 */
function psr_body(ServerRequestInterface $request): array
{
    [$request, $sent] = psr_sent($request);
    return [$request, $sent->text()];
}

/**
 * What a PSR-7 request carries, and the request to hand on. Its stream is put back where it was; one that can only be
 * read once is replaced by one that gives the same bytes, without waiting for the rest of them.
 *
 * @return array{0: ServerRequestInterface, 1: Sent}
 */
function psr_sent(ServerRequestInterface $request): array
{
    try {
        $length = $request->getHeaderLine('Content-Length');
        if (!carries_body($request->getMethod(), $length, $request->getHeaderLine('Transfer-Encoding'))) {
            return [$request, new Sent()];
        }
        $type = $request->getHeaderLine('Content-Type');
        if (stripos($type, 'multipart/') === 0 && ($request->getParsedBody() || $request->getUploadedFiles())) {
            $name = static function (mixed $f) use (&$name): mixed {
                return is_array($f) ? array_map($name, $f) : [$f->getClientFilename(), $f->getClientMediaType()];
            };
            return [$request, new Sent($type, fields: [$name($request->getUploadedFiles()), $request->getParsedBody()])];
        }
        $body = $request->getBody();
        $at = $body->isSeekable() ? $body->tell() : null;
        if ($at) {
            $body->seek(0);
        }
        $bytes = '';
        $endless = false;
        $read = static fn (int $n): string => $body->eof() ? '' : $body->read($n);
        if ($body->isReadable()) {
            $here = (int) $length > 0 || $body->getSize() !== null || ($body->getMetadata('uri') === 'php://input' && php_has_read());
            $endless = endless($type, $here);
            $bytes = read_up_to($read, $endless);
        }
        $rest = $once = null;
        $more = $endless || strlen($bytes) === MAX_READ;
        if ($bytes !== '' || $at) {
            try {
                $at === null ? throw new \RuntimeException('it can only be read once') : $body->seek($at);
                $rest = !$more || $endless ? null : static function (callable $each) use ($body, $bytes, $at, $read): void {
                    try {
                        $body->seek(strlen($bytes));
                        read_on($read, $each);
                    } finally {
                        $body->seek($at);
                    }
                };
            } catch (\Throwable) {
                $once = new ReplayStream(substr($bytes, (int) $at), $body, $endless);
                $request = $request->withBody($once);
            }
        }
        // Read before by something else, and gone: what that made of it is what there is.
        $fields = $bytes === '' && $request->getParsedBody() ? $request->getParsedBody() : null;
        return [$request, new Sent($type, $request->getHeaderLine('Content-Encoding'), $bytes, $fields, rest: $rest, once: $more ? $once : null)];
    } catch (\Throwable) {
        return [$request, new Sent()]; // it can't be read here: the app will find the same
    }
}
