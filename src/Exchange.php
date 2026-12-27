<?php

declare(strict_types=1);

namespace Doxa\Guard;

use Psr\Http\Message\ResponseInterface;

/*
 * The business check, when the app's owner has it on: Doxa's AI looks through what people ask of the app and what it
 * answers, for gaps no attack pattern shows, such as a price that can be changed or an order that is somebody else's.
 *
 * What goes to Doxa for it is made here, inside the app, and it is not the request. Only what is known to be harmless is
 * in it: the names of the fields, amounts, dates, and words such as "paid" or "admin". Ids are swapped for a code, the same
 * one each time, so that it can be seen when two people ask for the same thing. Of everything else, such as a password in a
 * field this has never heard of, only the length leaves the app. Doxa deletes it every day. The same as
 * src/guard/exchange.ts of the main guard.
 */

/** Longer requests and answers are only counted. */
const MAX_SEEN = 65_536;
const MAX_TOLD = 4_000;
const MAX_DEPTH = 6;
const MAX_FIELDS = 40;
const MAX_ITEMS = 3;

const HIDDEN = '[hidden]';
const PERSONAL = '[personal]';
const SECRET_NAMES = '/passw|passc|passph|passk|pwd|secret|credential|token|cookie|session|signature|apikey|card|cvv|cvc|iban|bearer|jwt|private|csrf|xsrf|saml|assertion|verifier|recovery/';
const SECRET_WORDS = 'pass pw cred creds sig key keys auth authorization pin otp totp mfa pan ssn sid hash salt nonce seed '
    . 'mnemonic retype repeat';
const PERSONAL_NAMES = '/e-?mail|phone|mobile|msisdn|address|street|firstname|lastname|fullname|surname|username|birth|passport|latitude|longitude|national|citizen|taxid|licen[cs]e|blood|patient|diagnos|religion|ethnic/';
const PERSONAL_WORDS = 'name tel fax dob born lat lng lon ip zip postcode gender nationality';
/** Fields whose numbers are left as they are. */
const AMOUNT_FIELDS = '/(price|amount|total|sum|qty|quantity|count|cost|fees?|tax|vat|discount|balance|rate|percent|points|stock|limit|offset|page|size|shipping|tip|score|units?|duration|seats|days|hours|minutes|months|weight|statuscode|prix|precio|preis|montant|monto|betrag|cantidad|menge|quantite|waga|meten|bizat)(usd|eur|gbp|etb|cents?)?$/D';
/** Fields that hold one of a few words, which is left as it is. */
const CHOICE_FIELDS = '/(status|type|roles?|kind|currency|plan|method|action|event|level|tier|mode|permissions?|country|currencycode|countrycode|provider|gateway|channel|locale)$/D';
/** Fields that hold an id. */
const ID_FIELDS = '/(ids?|uuid|guid|ref|reference|order|orderno|ordernumber|invoice|sku|product|item|slug|coupon|couponcode|promo|promocode|voucher|vouchercode)$/D';
/** Words that say nothing about anybody, in any field. */
const PLAIN_WORDS = 'paid unpaid pending active inactive open closed draft new done failed success succeeded ok error approved '
    . 'rejected cancelled canceled refunded refund shipped delivered processing completed expired enabled '
    . 'disabled admin user owner member guest staff manager customer free pro basic premium monthly yearly card '
    . 'cash bank wallet yes no true false on off all none asc desc usd eur gbp etb';
/** Objects that often have people or ids as the names of their fields. */
const PEOPLE_FIELDS = '/(members|users|people|participants|customers|players|contacts|friends|attendees|unread)$/D';
/** Letters as in a token: no word is written like that. */
const JUMBLE = '/([A-Z][a-z]){4}|[a-z]{21}/';
const UUID = '/^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$/D';
const STATIC_FILES = '/\.(js|mjs|css|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|m4s|ts|m3u8|mp3|wav|pdf|zip|wasm)$/D';
/** Parts of an address after which comes something secret, or somebody. */
const SECRET_PARTS = '/reset|verif|unlock|log-?in|sign-?in|2fa|mfa|hook|invit|share|magic|activat|confirm|unsub|passw|token|otp|secret|auth|(^|[-_])(codes?|keys?|pin)$|^[a-z]$/D';
const PEOPLE_PARTS = '/^(users?|profiles?|people|members?|customers?|authors?|accounts?|players?|drivers?|contacts?)$/D';
/** What does come after those as a part of the app itself. */
const STEP_PARTS = 'reset confirm request email e-mail phone sms new change forgot verify verify-email verify-otp resend '
    . 'status check send start complete done success user users callback password session sessions login log-in '
    . 'logout signin sign-in signout signup sign-up register refresh me csrf providers google github apple '
    . 'facebook microsoft stripe paypal chapa telebirr otp code token tokens list search settings orders count '
    . 'export import bulk invite invites api public admin payment payments delete edit create update';

/** @return \Closure(string): string the code that stands for an id: the same for the same id in the same app, and no way back */
function coder(string $key): \Closure
{
    return static fn (string $value): string => '#' . substr(hash_hmac('sha256', $value, $key), 0, 8);
}

/** In small letters as JavaScript has it, whatever language the server is set to: in Turkish, PHP's own makes no i of an I. */
function small(string $s): string
{
    // The two here are the only other characters whose small letter is a plain one.
    return plain_small(strtr($s, ["\u{212A}" => 'k', "\u{130}" => "i\u{307}"]));
}

/** The same for the plain letters only, as JavaScript's patterns have it. */
function plain_small(string $s): string
{
    return strtr($s, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
}

/** Whether $word is one of those in $list, which has a space between each two. */
function one_of(string $word, string $list): bool
{
    static $sets = [];
    return isset(($sets[$list] ??= array_flip(explode(' ', $list)))[$word]);
}

/** Without the blanks around it, those of every language. */
function trimmed(string $s): string
{
    $blank = '[\x09-\x0D\x20\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]';
    return preg_replace("~^$blank++|(?<!$blank)$blank++\\z~u", '', $s) ?? throw new \RuntimeException('reading text: ' . preg_last_error_msg());
}

/** A field's name in small letters without the marks between its words. */
function plain_name(string $name): string
{
    return (string) preg_replace('/[^a-z0-9]/', '', small($name));
}

/** What a field's name says about it: 'secret', 'personal' or nothing. */
function kind_of(string $name): ?string
{
    $apart = preg_replace('/([a-z0-9])([A-Z])/', '$1 $2', $name) ?? throw new \RuntimeException('reading a name: ' . preg_last_error_msg());
    $words = preg_split('/[^a-z0-9]+/', small($apart)) ?: throw new \RuntimeException('reading a name: ' . preg_last_error_msg());
    $whole = implode($words);
    $has = static fn (string $list): bool => array_filter($words, static fn (string $w): bool => one_of($w, $list)) !== [];
    return match (true) {
        preg_match(SECRET_NAMES, $whole) === 1 || $has(SECRET_WORDS) => 'secret',
        preg_match(PERSONAL_NAMES, $whole) === 1 || $has(PERSONAL_WORDS) => 'personal',
        default => null,
    };
}

/** Whether the digits could be a card's: the last one of a card checks the others. */
function maybe_card(string $digits): bool
{
    $n = strlen($digits);
    if ($n < 12 || $n > 19) {
        return false;
    }
    $sum = 0;
    for ($i = 0; $i < $n; $i++) {
        $d = (int) $digits[$n - 1 - $i];
        if ($i % 2 && ($d *= 2) > 9) {
            $d -= 9;
        }
        $sum += $d;
    }
    return $sum % 10 === 0;
}

/** In characters, not bytes. */
function length_of(string $t): string
{
    return 'text(' . strlen((string) preg_replace('/[\x80-\xBF]/', '', $t)) . ')';
}

/** An id as a code. Not what may be a card, nor what is as long as a phone number: a code of that can be guessed. */
function safe_id(string $t, \Closure $coded): string
{
    $digits = (string) preg_replace('/[ .+-]/', '', $t);
    if (!preg_match('/^[0-9]+$/D', $digits)) {
        return preg_match('/^[A-Za-z0-9_.-]{1,64}$/D', $t) ? $coded($t) : length_of($t);
    }
    $n = strlen($digits);
    return maybe_card($digits) ? HIDDEN : ($n > 8 && $n < 16 ? "number($n)" : $coded($t));
}

/** Text as it may leave the app: what is known to be harmless, ids as a code, and of the rest only the length. */
function safe_text(string $text, string $name, \Closure $coded): string
{
    $t = trimmed($text);
    if ($t === '') {
        return '';
    }
    $field = plain_name($name);
    if (preg_match('/^-?[0-9][0-9 .,]*$/D', $t)) {
        $digits = (string) preg_replace('/[^0-9]/', '', $t);
        return match (true) {
            maybe_card($digits) => HIDDEN,
            strlen($digits) < 13 && preg_match(AMOUNT_FIELDS, $field) && !str_ends_with($field, 'account') => $t,
            preg_match(ID_FIELDS, $field) === 1 => safe_id($t, $coded),
            preg_match('/^-?([0-9]{1,2}|[0-9]{1,6}[.][0-9]{2})$/D', $t) === 1 => $t,
            default => ($t[0] === '-' ? '-' : '') . 'number(' . strlen($digits) . ')',
        };
    }
    if (preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}(T[0-9:.]{5,15}(Z|[+-][0-9]{2}:?[0-9]{2})?)?$/D', $t)) {
        return strcmp($t, '2020') >= 0 ? $t : PERSONAL; // a date long ago is most likely somebody's birthday
    }
    if (preg_match(UUID, $t)) {
        return $coded($t);
    }
    if (one_of(small($t), PLAIN_WORDS) || (preg_match(CHOICE_FIELDS, $field) && preg_match('/^[A-Za-z][A-Za-z_.-]{0,23}$/D', $t))) {
        return $t;
    }
    return preg_match(ID_FIELDS, $field) ? safe_id($t, $coded) : length_of($t);
}

/** What JSON holds, as it may leave the app. Objects are \stdClass here, before and after, so that {} never becomes []. */
function safe_value(mixed $value, string $name, int $depth, \Closure $coded): mixed
{
    if ($value === null || is_bool($value)) {
        return $value;
    }
    $kind = $name === '' ? null : kind_of($name);
    if ($kind !== null) {
        return $kind === 'secret' ? HIDDEN : PERSONAL;
    }
    if (is_int($value) || is_float($value)) {
        $size = abs($value);
        if (!($size < 1e10)) {
            return 'number';
        }
        if (floor($size) == $size) {
            $out = safe_text((string) (int) $value, $name, $coded);
            return $out === (string) (int) $value ? (int) $value : $out;
        }
        return preg_match(AMOUNT_FIELDS, plain_name($name)) || floor($size * 100 + 0.5) / 100 === $size ? $value : 'number';
    }
    if (is_string($value)) {
        return safe_text($value, $name, $coded);
    }
    if ($depth >= MAX_DEPTH) {
        return '[deeper]';
    }
    if (is_array($value)) {
        $out = array_map(static fn (mixed $v): mixed => safe_value($v, $name, $depth + 1, $coded), array_slice($value, 0, MAX_ITEMS));
        if (count($value) > MAX_ITEMS) {
            $out[] = '+' . (count($value) - MAX_ITEMS) . ' more';
        }
        return $out;
    }
    $fields = fields_of($value);
    $out = new \stdClass();
    $people = preg_match(PEOPLE_FIELDS, plain_name($name)) === 1;
    foreach ($people ? [] : array_slice($fields, 0, MAX_FIELDS, true) as $k => $v) {
        $out->{safe_name((string) $k, $coded)} = safe_value($v, (string) $k, $depth + 1, $coded);
    }
    $more = count($fields) - ($people ? 0 : MAX_FIELDS);
    if ($more > 0) {
        $out->{'+'} = "$more more";
    }
    return $out;
}

/** The fields of an object, in the main guard's order: JavaScript puts names that are whole numbers first. PHP has those as int. */
function fields_of(\stdClass $object): array
{
    $all = (array) $object;
    $numbers = array_filter($all, static fn (int|string $k): bool => is_int($k) && $k >= 0 && $k < 4_294_967_295, ARRAY_FILTER_USE_KEY);
    ksort($numbers);
    return $numbers + $all;
}

/** Some apps use an id, a token or an email address as the name of a field. */
function safe_name(string $name, \Closure $coded): string
{
    return match (true) {
        preg_match('/^[A-Za-z_$][A-Za-z0-9_$.[\]-]{0,39}$/D', $name) && !preg_match('/[0-9]{2}|[0-9][^0-9]+[0-9]/', (string) preg_replace('/\[[0-9]{1,2}\]/', '', $name)) && !preg_match(JUMBLE, $name) => $name,
        str_contains($name, '@') => PERSONAL,
        preg_match(UUID, $name) === 1 => $coded($name),
        default => length_of($name),
    };
}

/** Percent-decoding as JavaScript has it: null when any of it is not valid. */
function decode_strict(string $s): ?string
{
    $out = preg_match('/%(?![0-9A-Fa-f]{2})/', $s) ? null : rawurldecode($s);
    return $out !== null && preg_match('//u', $out) ? $out : null;
}

/** The fields of a form. Not parse_str(), which changes names, makes lists of name[] and keeps only the last of two. */
function read_form(string $text): \stdClass
{
    $out = [];
    foreach (array_slice(explode('&', $text), 0, 200) as $pair) {
        if (!str_contains($pair, '=')) {
            continue; // no name of a field: it may be the rest of a value with a "&" in it
        }
        [$k, $v] = array_map(static fn (string $s): string => decode_strict(strtr($s, '+', ' ')) ?? $s, explode('=', $pair, 2));
        if ($v === '') {
            continue; // ?sometoken= is no name of a field
        }
        $out[$k] = isset($out[$k]) ? [...(array) $out[$k], $v] : $v;
    }
    return (object) $out;
}

/** Whether this is more than MAX_SEEN characters, as JavaScript counts them: those of four bytes are two. */
function too_long(string $text): bool
{
    return strlen($text) > MAX_SEEN && strlen((string) preg_replace('/[\x80-\xBF]/', '', $text)) + (int) preg_match_all('/[\xF0-\xF4]/', $text) > MAX_SEEN;
}

/** JSON without blanks, and numbers as they are whatever php.ini says about them. */
function compact_json(mixed $value): string
{
    $digits = ini_get('serialize_precision');
    $digits === '-1' || ini_set('serialize_precision', '-1');
    try {
        return json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    } finally {
        $digits === '-1' || ini_set('serialize_precision', (string) $digits);
    }
}

/** What a body holds, as it may leave the app. Null for what is neither JSON nor a form. */
function safe_body(?string $text, string $type, \Closure $coded): mixed
{
    if ($text === null || $text === '') {
        return null;
    }
    if ($text === 'long' || too_long($text)) {
        return 'long';
    }
    $text = utf8($text);
    // By its shape first: JSON sent as a form, as some tools do, would be cut at every "&", also inside a password.
    if (preg_match('/^[\s\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]*+[[{]/u', $text)) {
        $value = json_decode($text, false, MAX_SEEN);
    } elseif (str_contains(plain_small($type), 'form-urlencoded')) {
        $value = read_form($text);
    } else {
        return null;
    }
    if ($value === null) {
        return null; // broken
    }
    $out = safe_value($value, '', 0, $coded);
    if (strlen(compact_json($out)) <= MAX_TOLD) {
        return $out;
    }
    return ['large' => is_array($value) ? count($value) : array_map(static fn (int|string $k): string => safe_name((string) $k, $coded), array_slice(array_keys(fields_of($value)), 0, MAX_FIELDS))];
}

/** A page's address without what may be a token or somebody's. */
function safe_path(string $path, \Closure $coded): string
{
    $out = [];
    $before = '';
    $secret = false;
    foreach (array_slice(explode('/', cut(utf8($path), 1_000)), 0, 20) as $raw) {
        $p = decode_strict($raw) ?? $raw;
        $out[] = match (true) {
            $p === '' || one_of(small($p), STEP_PARTS) || preg_match('/^v[0-9]{1,2}$/D', $p) => $p,
            str_contains($p, '@') => PERSONAL,
            $secret => HIDDEN, // /reset/482913
            preg_match('/^[0-9]+$/D', $p) || preg_match(UUID, $p) => safe_id($p, $coded),
            preg_match(PEOPLE_PARTS, plain_small($before)) === 1 => PERSONAL,
            preg_match('/^[A-Za-z][A-Za-z_-]{0,39}(\.[a-z][a-z0-9]{0,4}){0,2}$/D', $p) && !preg_match(JUMBLE, $p) => $p,
            default => preg_match('/[0-9]/', $p) ? safe_id($p, $coded) : length_of($p),
        };
        $before = $p;
        $secret = $secret || preg_match(SECRET_PARTS, plain_small($p)) === 1;
    }
    return implode('/', $out);
}

/** Whether a request can say anything about how the app works. */
function tells(string $method, string $path): bool
{
    return $method !== 'OPTIONS' && !(in_array($method, ['GET', 'HEAD'], true) && preg_match(STATIC_FILES, plain_small($path)));
}

/**
 * The site's own address, as the visitor's request names it. Only a public name: never an IP address, a port or a name
 * inside a network.
 */
function site_of(?string $host): ?string
{
    $name = small(trim(explode(',', substr((string) $host, 0, 300), 2)[0]));
    $name = (string) preg_replace('/\.\z/', '', (string) preg_replace('/:[0-9]{1,5}\z/', '', $name));
    return strlen($name) <= 253 && preg_match('/\A([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])\z/', $name)
        && !preg_match('/\.(local|localhost|internal|lan|home|corp|test|invalid|arpa)\z/', $name) ? $name : null;
}

/**
 * One request and what the app answered, as Doxa gets it.
 *
 * @param array{ip: string, method: string, path: string, query?: ?string, host?: ?string, userAgent?: ?string, authorization?: ?string,
 *   cookie?: ?string, type?: ?string, body?: ?string, status?: ?int, ms?: int|float|null, answer?: ?string} $s as the
 *   adapters hand it over, whole and still inside the app
 * @param float $at when, in seconds
 * @return array{at: string, who: string, method: string, path: string, site?: string, query?: mixed, status?: int, ms?: int, sent?: mixed, answered?: mixed}
 *   who is a code for who asked. u: signed in, as far as can be seen; v: anyone else
 */
function exchange(array $s, \Closure $coded, float $at): array
{
    $who = (string) ($s['authorization'] ?? '');
    foreach ($who === '' ? explode(';', utf8((string) ($s['cookie'] ?? ''))) : [] as $c) {
        $c = trimmed($c);
        if (preg_match('/sess|auth|token|sid|jwt|login|user/', plain_small(explode('=', $c, 2)[0]))) {
            $who = $c;
            break;
        }
    }
    $type = (string) ($s['type'] ?? '');
    // Of an upload the guard has what PHP made of it, as JSON. The main guard tells nothing of uploads.
    $body = str_starts_with(small(ltrim($type)), 'multipart/') ? null : $s['body'] ?? null;
    $ms = (int) floor($at * 1000 + 0.0005);
    return [
        'at' => gmdate('Y-m-d\TH:i:s', intdiv($ms, 1000)) . sprintf('.%03dZ', $ms % 1000),
        'who' => ($who === '' ? 'v' : 'u') . $coded($who === '' ? $s['ip'] . ' ' . ($s['userAgent'] ?? '') : $who),
        'method' => substr(strtoupper($s['method']), 0, 10),
        'path' => safe_path($s['path'], $coded),
    ] + array_filter([
        'site' => site_of($s['host'] ?? null),
        'query' => safe_body(cut(utf8((string) ($s['query'] ?? '')), 4_000), 'form-urlencoded', $coded),
        'status' => $s['status'] ?? null,
        'ms' => isset($s['ms']) ? (int) floor($s['ms'] + 0.5) : null,
        'sent' => safe_body($body, $type, $coded),
        'answered' => safe_body($s['answer'] ?? null, '', $coded),
    ], static fn (mixed $v): bool => $v !== null);
}

/** What the app answered, for exchange(): its text when it is JSON, 'long' when that is too much, else null. */
function answer_text(string $bytes, string $encoding = ''): ?string
{
    $kind = small(trim($encoding));
    if ($kind === '' && str_starts_with($bytes, "\x1F\x8B")) {
        $kind = 'gzip';
    }
    if ($kind !== '' && $kind !== 'identity') {
        if (strlen($bytes) > MAX_SEEN) {
            return 'long';
        }
        $bytes = unpack_body($bytes, $kind);
    }
    if (!preg_match('/^\s*[[{]/', $bytes)) {
        return null;
    }
    return strlen($bytes) > MAX_SEEN ? 'long' : $bytes;
}

/**
 * The answer in PHP's own output buffer (output_buffering in php.ini, 4096 in the one for production), once the app is
 * done. It is only looked at, so nothing changes for the visitor. Null when some of it is on its way already, or there is
 * no buffer. Shield never starts one of its own: a download the app sends with readfile() would then have to fit in memory.
 */
function buffered_answer(): ?string
{
    if (ob_get_level() !== 1 || headers_sent() || (int) ob_get_length() === 0) {
        return null;
    }
    $encoding = '';
    foreach (headers_list() as $h) {
        if (preg_match('/^content-encoding:(.*)$/iD', $h, $m)) {
            $encoding = $m[1];
        }
    }
    return answer_text((string) ob_get_contents(), $encoding);
}

/** The answer in a PSR-7 response. Only a body that is there already and can be read again is read, and put back where it was. */
function psr_answer(ResponseInterface $response): ?string
{
    try {
        if (stripos($response->getHeaderLine('Content-Type'), 'json') === false) {
            return null;
        }
        $body = $response->getBody();
        $size = $body->getSize(); // null: it is still being made, and reading would wait for it
        if (!$size || !$body->isSeekable() || !$body->isReadable()) {
            return null;
        }
        if ($size > MAX_SEEN) {
            return 'long';
        }
        $at = $body->tell();
        try {
            $body->seek(0);
            $bytes = '';
            while (strlen($bytes) <= MAX_SEEN && !$body->eof() && ($part = $body->read(MAX_SEEN + 1 - strlen($bytes))) !== '') {
                $bytes .= $part;
            }
        } finally {
            $body->seek($at);
        }
        return answer_text($bytes, $response->getHeaderLine('Content-Encoding'));
    } catch (\Throwable) {
        return null;
    }
}

/** The answer in a Laravel or Symfony response. One that is streamed, or a file, has no content to give. */
function symfony_answer(mixed $response): ?string
{
    try {
        if (!is_object($response) || !isset($response->headers) || !method_exists($response, 'getContent') || stripos((string) $response->headers->get('Content-Type'), 'json') === false) {
            return null;
        }
        $content = $response->getContent();
        return is_string($content) ? answer_text($content, (string) $response->headers->get('Content-Encoding')) : null;
    } catch (\Throwable) {
        return null;
    }
}

/**
 * Sends exchanges to Doxa. What can't be sent is dropped: the app never waits for it, and nothing is ever in a file but
 * how many were sent this minute.
 *
 * PHP ends with every request. So with APCu, summaries wait in shared memory until there are enough for a batch, or ten
 * seconds have passed; a process that lives on keeps them itself; and without either, each request sends its own once the
 * visitor has their page, and fewer of them: one that would have to wait for another is dropped. The limits hold for all of the app's processes on a server together.
 */
final class ExchangeSender
{
    /** At most this many a minute from one server: enough to see how an app works, and never a load on it. */
    private const A_MINUTE = 300;
    /** When each takes a request of its own to Doxa: those count for the limit that attack events come under too. */
    private const ALONE_A_MINUTE = 60;
    private const BATCH = 50;
    private const EVERY_MS = 10_000;
    private const PAUSE_MS = 600_000;
    /** Summaries waiting at once, and seconds that one may stay in shared memory. */
    private const MOST = 200;
    private const KEEP_SEC = 600;

    /** @var array{0: array, 1: float}|null the last request, not summed up yet */
    private ?array $last = null;
    /** @var list<string> as JSON */
    private array $batch = [];
    private int $since = 0;
    private bool $livesOn;
    private ?\Closure $coded = null;
    /** @var callable fn(): bool */
    private $wanted;
    /** @var callable fn(): float */
    private $clock;

    /**
     * @param string $dir the Reporter's folder: the counts are kept in its state file
     * @param callable|null $wanted fn(): bool, whether the owner still has the business check on
     * @param string|null $shared a name of this app's own for what waits in APCu; null keeps to this process
     */
    public function __construct(private string $dir, private string $key, private string $url, ?callable $wanted = null, private ?string $shared = null, private float $timeout = 3.0, ?callable $clock = null, ?bool $livesOn = null)
    {
        $this->wanted = $wanted ?? static fn (): bool => true;
        $this->clock = $clock ?? static fn (): float => microtime(true);
        $this->livesOn = $livesOn ?? in_array(PHP_SAPI, ['cli', 'embed', 'phpdbg'], true);
        if ($shared !== null) {
            $this->shared = function_exists('apcu_enabled') && apcu_enabled() ? "doxa:told:$shared:" : null;
        }
    }

    /** Where they go. $doxaUrl is as in RemoteRules::cloudRulesUrl(). */
    public static function url(?string $doxaUrl = null): string
    {
        return (string) preg_replace('~[^/]+$~D', 'exchanges', RemoteRules::cloudEventsUrl($doxaUrl));
    }

    /** Whether this request is worth handing over. Ask before copying an answer. Never throws. */
    public function watches(string $method, string $path): bool
    {
        try {
            return tells($method, $path) && ($this->wanted)() && $this->room($this->now(read_file($this->dir . '/state')['told'] ?? []));
        } catch (\Throwable) {
            return false;
        }
    }

    /** Take a request the app has answered, as exchange() reads it. It is only remembered until settle(). Never throws. */
    public function seen(array $s): void
    {
        if ($this->last !== null) { // a process that lives on
            $this->livesOn = true;
            $this->settle();
        }
        $this->last = [$s, ($this->clock)()];
    }

    /** Whether there is anything to do, so whether to close the visitor's connection first. Never throws. */
    public function waiting(): bool
    {
        return $this->last !== null || $this->batch !== [];
    }

    /** Sum up the last request, once it is answered. Takes no longer than a request's own check. Never throws. */
    public function settle(): void
    {
        [$last, $this->last] = [$this->last, null];
        if ($last === null) {
            return;
        }
        try {
            if (!($this->wanted)() || !$this->count()) {
                return;
            }
            $json = compact_json(exchange($last[0], $this->coded ??= coder($this->key), $last[1]));
            if ($this->shared !== null) {
                $this->share($json);
            } elseif (count($this->batch) < self::MOST) {
                $this->since = $this->batch === [] ? $this->ms() : $this->since;
                $this->batch[] = $json;
            }
        } catch (\Throwable) {
            // A fault here never reaches the app, nor its logs: they would show what this keeps to itself.
        }
    }

    /**
     * Send what is waiting, when it is time to. Only once the visitor has their page. $now: this process is about to stop,
     * or there is no telling when it can send again. Never throws.
     */
    public function run(bool $now = false): void
    {
        $this->settle();
        try {
            if (!$this->due($now)) {
                return;
            }
            // One process at a time, or a slow Doxa could keep all of a small PHP-FPM pool busy.
            $until = $this->ms() + (int) ($this->timeout * 1000) * 4 + 1_000;
            $keep = false;
            $mine = ($this->wanted)() && $this->change(function (array $t) use ($until, &$keep): ?array {
                $keep = $this->livesOn && $t['pause'] <= $this->ms(); // then another is only sending just now
                return max($t['pause'], $t['busy']) <= $this->ms() ? ['busy' => $until] + $t : null;
            });
            if (!$mine) {
                $this->batch = $keep ? $this->batch : [];
                return;
            }
            $ok = false;
            try {
                $batch = $this->take();
                for ($i = 0; $i < 4 && $batch !== [] && $this->send($batch); $i++) {
                    $batch = $i < 3 ? $this->take() : [];
                }
                $ok = $batch === [];
            } finally {
                $pause = $ok ? 0 : $this->ms() + self::PAUSE_MS;
                $this->batch = $ok ? $this->batch : [];
                $this->change(static fn (array $t): array => ['busy' => $t['busy'] === $until ? 0 : $t['busy'], 'pause' => max($pause, $t['pause'])] + $t);
            }
        } catch (\Throwable) {
        }
    }

    /** Whether what waits is shared with the app's other processes, so that any of them can send it. */
    public function shares(): bool
    {
        return $this->shared !== null;
    }

    /** This process is about to stop: what only it has goes now. Never throws. */
    public function stop(): void
    {
        if ($this->shared === null && $this->waiting()) {
            $this->run(true);
        }
    }

    private function ms(): int
    {
        return (int) (($this->clock)() * 1000);
    }

    private function due(bool $now): bool
    {
        if ($this->shared === null) {
            return $this->batch !== [] && ($now || !$this->livesOn || count($this->batch) >= self::BATCH || $this->ms() - $this->since >= self::EVERY_MS);
        }
        $waiting = (int) apcu_fetch($this->shared . 'in') - (int) apcu_fetch($this->shared . 'out');
        if ($waiting === 0) {
            return false;
        }
        apcu_add($this->shared . 'next', 0);
        $next = (int) apcu_fetch($this->shared . 'next');
        // Only one of the processes that see it is time can move it on.
        return $now || $waiting >= self::BATCH || ($this->ms() >= $next && apcu_cas($this->shared . 'next', $next, $this->ms() + self::EVERY_MS));
    }

    private function share(string $json): void
    {
        apcu_add($this->shared . 'in', 0);
        apcu_add($this->shared . 'out', 0);
        if ((int) apcu_fetch($this->shared . 'in') - (int) apcu_fetch($this->shared . 'out') < self::MOST) {
            apcu_store($this->shared . apcu_inc($this->shared . 'in'), $json, self::KEEP_SEC);
        }
    }

    /** @return list<string> up to a batch of what is waiting. No other process gets the same. */
    private function take(): array
    {
        if ($this->shared === null) {
            return array_splice($this->batch, 0, self::BATCH);
        }
        do {
            $out = (int) apcu_fetch($this->shared . 'out');
            $in = (int) apcu_fetch($this->shared . 'in');
            $to = min($in, $out + self::BATCH); // less than $out when APCu made room and lost one of the two
            if ($to === $out) {
                return [];
            }
        } while (!apcu_cas($this->shared . 'out', $out, $to));
        $all = [];
        for ($i = $out + 1; $i <= $to; $i++) {
            $json = apcu_fetch($this->shared . $i);
            apcu_delete($this->shared . $i);
            is_string($json) && $all[] = $json;
        }
        return $all;
    }

    /** @param list<string> $batch */
    private function send(array $batch): bool
    {
        [$status] = RemoteRules::http('POST', $this->url, ['Content-Type: application/json', 'Authorization: Bearer ' . $this->key], '{"exchanges":[' . implode(',', $batch) . ']}', $this->timeout);
        return $status >= 200 && $status <= 299;
    }

    /** Count one more this minute, if there is room for it. */
    private function count(): bool
    {
        return $this->change(fn (array $t): ?array => $this->room($t) ? ['n' => $t['n'] + 1] + $t : null);
    }

    /** Whether nothing went wrong lately, and this minute is not full. */
    private function room(array $t): bool
    {
        return $t['pause'] <= $this->ms() && $t['n'] < ($this->shared !== null || $this->livesOn ? self::A_MINUTE : self::ALONE_A_MINUTE);
    }

    /** @return array{minute: int, n: int, pause: int, busy: int} what the processes share, as it is by now */
    private function now(mixed $t): array
    {
        $ms = $this->ms();
        $t = is_array($t) ? $t : [];
        $minute = intdiv($ms, 60_000);
        return [
            'minute' => $minute,
            'n' => ($t['minute'] ?? 0) === $minute ? (int) ($t['n'] ?? 0) : 0,
            'pause' => (int) ($t['pause'] ?? 0),
            'busy' => (int) ($t['busy'] ?? 0), // until then at most, should it be stopped halfway
        ];
    }

    /**
     * @param callable $change fn(array $t): ?array, what now() gives; null when there is no room
     * @return bool whether it was changed. Without a place for the limits there are none, so then nothing is sent.
     */
    private function change(callable $change): bool
    {
        $did = false;
        $kept = change_file($this->dir . '/state', function (array $have) use ($change, &$did): ?array {
            $new = $change($this->now($have['told'] ?? []));
            $did = $new !== null;
            return $did ? ['told' => $new] + $have : null;
        });
        return $did && $kept;
    }
}
