<?php

declare(strict_types=1);

/**
 * The guard behind Doxa Shield for PHP: it reads the same doxa-shield.json as every Doxa guard and answers the same. In
 * enforce mode it refuses with a 429 or 403; in shadow mode it only records. Apps use Doxa\Shield, which adds the safe
 * defaults and the connection to Doxa.
 *
 * What it looks for is in lists.php, the basic list, until Doxa's full one comes with the signed rules (RemoteRules.php).
 * PHP usually starts fresh for every request, so counters and bans are kept in a Store (Store.php): APCu when it is
 * installed, otherwise small locked files in the temp folder.
 */

namespace Doxa\Guard;

require_once __DIR__ . '/lists.php';
require_once __DIR__ . '/Store.php';
require_once __DIR__ . '/Body.php';
require_once __DIR__ . '/Long.php';
require_once __DIR__ . '/Exchange.php';
require_once __DIR__ . '/Access.php';

/** This package's version, as in composer.json. */
const VERSION = '1.3.0';
const BOT_CATEGORIES = ['attack_tool', 'no_user_agent', 'script_client', 'fake_browser'];
/** What an exception can skip for the whole app. The other checks need paths or addresses. */
const SKIP_ANYWHERE = ['no_user_agent', 'script_client', 'fake_browser'];
const SIGNALS = ['not_found', 'auth_failures', 'server_errors', 'secret_files', 'attack_patterns', 'odd_methods'];
const PRIVATE_NETS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', '0.0.0.0/8', '::1/128', '::/128', 'fc00::/7', 'fe80::/10'];

function load_config(string $path): array
{
    $v = json_decode((string) file_get_contents($path), true);
    if (!is_array($v)) {
        throw new \InvalidArgumentException("$path is not valid JSON.");
    }
    return $v;
}

/**
 * Doxa's default rules, the same in every guard, blocking from day one; set the mode to
 * shadow to only watch. Search engines and AI crawlers are never caught by them, and real visitors only by posting to
 * a sign-in page more than ten times in a minute. The ban is short, so somebody who shares an address with a prober is
 * soon let back in; it doubles on repeats.
 */
function starter_config(): array
{
    return json_decode(STARTER_JSON, true);
}

/** A rule's path prefixes, given as paths or as path. None means every path. */
function rule_paths(array $rule): array
{
    if (!empty($rule['paths'])) {
        return (array) $rule['paths'];
    }
    return isset($rule['path']) ? [$rule['path']] : [];
}

/** Whether a rule for $prefix covers this path, by whole segments: /api covers /api/x but not /apikeys. */
function path_matches(string $path, string $prefix): bool
{
    [$p, $r] = [match_path($path), match_path($prefix)];
    return $p === $r || str_starts_with($p, rtrim($r, '/') . '/');
}

/**
 * Whether this is a page to sign in, sign up or enter a code, wherever it is and whatever is before its name:
 * /api/admin-login, /en/login, /portal/sign-in.php. A list of whole paths always misses some.
 */
function is_sign_in_path(string $path): bool
{
    $parts = array_values(array_filter(explode('/', match_path($path)), static fn (string $s): bool => $s !== ''));
    return ($parts[0] ?? '') === 'sessions' || first_match([SIGN_IN_NAME], ...array_map(fold(...), $parts)) !== null;
}

/**
 * Whether a path is opted out of guarding by one of these entries. It must be under the entry just as it came and in every
 * way an app might read it: /admin/..%2fapi/payments can be read as /api/payments, but an app may still serve /admin.
 * A blank entry, such as an unset setting, opts nothing out; only "/" opts out the whole site.
 */
function path_allowed(string $path, array $entries): bool
{
    $under = [];
    foreach ($entries as $entry) {
        if (is_string($entry) && trim($entry) !== '') {
            $under[] = allow_entry($entry);
        }
    }
    return $under && well_under($path, $under);
}

/** When a block_ip rule ends, in seconds; null when it is not an ISO date. */
function until_time(mixed $value): ?float
{
    if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}/', $value)) {
        return null;
    }
    try {
        return (float) (new \DateTimeImmutable($value, new \DateTimeZone('UTC')))->format('U.u');
    } catch (\Exception) {
        return null;
    }
}

/** The friendly name of the attack tool a user-agent names, such as "sqlmap" or "OWASP ZAP". */
function attack_tool(?string $userAgent, ?array $tools = null): ?string
{
    $ua = strtolower((string) $userAgent);
    foreach ($tools ?? ATTACK_TOOLS as $t) {
        if (str_contains($ua, $t)) {
            return TOOL_NAMES[$t] ?? $t;
        }
    }
    return null;
}

function normalize_ip(string $ip): string
{
    $ip = explode('%', $ip)[0];
    if (stripos($ip, '::ffff:') === 0 && filter_var(substr($ip, 7), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return substr($ip, 7);
    }
    return $ip;
}

function ip_in(string $ip, string $cidr): bool
{
    [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
    $a = @inet_pton(normalize_ip($ip));
    $b = @inet_pton((string) $net);
    if ($a === false || $b === false || strlen($a) !== strlen($b)) {
        return false;
    }
    $bits = $bits === null ? strlen($a) * 8 : (int) $bits;
    $bytes = intdiv($bits, 8);
    $rem = $bits % 8;
    if (substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
        return false;
    }
    if ($rem === 0) {
        return true;
    }
    $mask = chr((0xff << (8 - $rem)) & 0xff);
    return ($a[$bytes] & $mask) === ($b[$bytes] & $mask);
}

function valid_net(string $entry): bool
{
    [$net, $bits] = array_pad(explode('/', $entry, 2), 2, null);
    $b = @inet_pton((string) $net);
    if ($b === false) {
        return false;
    }
    return $bits === null || (ctype_digit($bits) && (int) $bits <= strlen($b) * 8);
}

/** IPv6 is counted per /64, since one home or phone usually holds a whole /64. */
function rate_key(string $ip): string
{
    $ip = normalize_ip($ip);
    $b = @inet_pton($ip);
    if ($b === false) {
        // Not an address. Kept short and readable, since it is a key in the store.
        return preg_match('~^[\x21-\x7e]{1,64}$~D', $ip) ? strtolower($ip) : 'other-' . substr(hash('sha256', $ip), 0, 16);
    }
    return strlen($b) === 16 ? inet_ntop(substr($b, 0, 8) . str_repeat("\0", 8)) . '/64' : $ip;
}

function is_private(string $ip): bool
{
    if ($ip === 'unknown') {
        return true; // no address at all, so everybody would share it
    }
    foreach (PRIVATE_NETS as $n) {
        if (ip_in($ip, $n)) {
            return true;
        }
    }
    return false;
}

/**
 * The visitor's address behind proxies. Each proxy adds the address it was called from at the end of
 * X-Forwarded-For, and the visitor can write anything before that, so this counts from the end. proxies is how
 * many there are (0: trust none). Private addresses there are proxies of your own and are passed over.
 * Kept the same in every guard (guards/shared-cases.json).
 */
function client_address(?string $forwarded, ?string $remote, bool|int $trustProxy): string
{
    $direct = $remote !== null && $remote !== '' ? $remote : 'unknown';
    $proxies = proxy_count($trustProxy);
    if ($proxies < 1) {
        return $direct;
    }
    $seen = forwarded_list((string) $forwarded);
    return $seen[visitor_at($seen, $proxies)] ?? $direct;
}

/** How many proxies a trustProxy setting stands for. */
function proxy_count(bool|int $trustProxy): int
{
    return max(0, (int) $trustProxy);
}

/** The addresses in X-Forwarded-For, in order, without ports and brackets. @return list<string> */
function forwarded_list(string $forwarded): array
{
    $seen = array_map(static fn (string $x): string => preg_replace('/^(?:(\d+\.\d+\.\d+\.\d+):\d+|\[([^\]]+)\](?::\d+)?)$/D', '$1$2', $x = trim($x)) ?? $x, explode(',', $forwarded));
    return array_values(array_filter($seen, static fn (string $x): bool => $x !== ''));
}

/** Which of them is the visitor. -1 when there are fewer than the proxies there are: this did not come through all of them. */
function visitor_at(array $seen, int $proxies): int
{
    $last = count($seen) - $proxies;
    for ($i = $last; $i >= 0; $i--) {
        if ($seen[$i] === 'unknown' || !is_private($seen[$i])) {
            return $i;
        }
    }
    return max(-1, $last);
}

/**
 * A TLS fingerprint (JA3 or JA4) as it is counted, or null for anything else: a header sent twice, left empty or made up.
 * Then the address is used.
 */
function clean_fingerprint(mixed $value): ?string
{
    $v = is_string($value) ? strtolower(trim($value, " \t\n\r\v\f")) : '';
    return preg_match(FINGERPRINT_SHAPE . 'D', $v) === 1 ? $v : null;
}

/**
 * The fingerprint that a proxy of yours passed on. Anyone can send a header, and one who makes up a new fingerprint for
 * each request is never banned, so it is read only on connections from the proxies that write it. Never throws.
 *
 * @param mixed $source array{header: string, from: list<string>}: the header, and the addresses or ranges of those proxies
 * @param string $peer who really connected, never an address from a header
 * @param callable $header fn(string $name): mixed, the header as one text, or a list of every copy that was sent
 */
function proxy_fingerprint(mixed $source, string $peer, callable $header): ?string
{
    try {
        $name = is_array($source) ? $source['header'] ?? null : null;
        $from = is_array($source) ? $source['from'] ?? null : null;
        if (!is_string($name) || $name === '' || !is_array($from) || !array_filter($from, static fn ($n): bool => is_string($n) && valid_net($n) && ip_in($peer, $n))) {
            return null;
        }
        $sent = $header($name);
        return clean_fingerprint(is_array($sent) ? (count($sent) === 1 ? reset($sent) : null) : $sent);
    } catch (\Throwable) {
        return null; // then the address is used
    }
}

/**
 * The same for the request that plain PHP is answering, where a header sent twice is one text with a comma, and so none.
 * Not everywhere: nginx before 1.23 with PHP-FPM leaves PHP only the last copy, and PHP's own server before 8.2.25 and
 * 8.3.13 only the first. Nothing here can tell then, getallheaders() neither, so the proxy must replace the header, not add
 * to it (README.md, "People who share an address").
 */
function sent_fingerprint(mixed $source): ?string
{
    return proxy_fingerprint($source, (string) ($_SERVER['REMOTE_ADDR'] ?? ''), static fn (string $name): mixed => $_SERVER['HTTP_' . strtoupper(strtr($name, '-', '_'))] ?? null);
}

/** A path in plain characters, its .. and . still in it: %41 and A are a, and \ is /. */
function plain_path(string $path): string
{
    if (str_contains($path, '%')) {
        $path = preg_replace_callback('/%([0-7][0-9a-fA-F])/', static fn (array $m): string => chr((int) hexdec($m[1])), $path) ?? throw new \RuntimeException('reading a path: ' . preg_last_error_msg());
    }
    return strtr($path, '\\ABCDEFGHIJKLMNOPQRSTUVWXYZ', '/abcdefghijklmnopqrstuvwxyz');
}

/**
 * A path as the app is likely to read it, for matching against a rule: /AUTH, //auth, /%61uth, /./auth, /x/../auth and
 * /auth;a=1 are all /auth, and so is /auth#x: no browser sends that, but apps leave out what follows the #. Only used to
 * compare; events keep the path as it came. $whole: with what follows a ; or # still in it, for apps that undo %2f first.
 */
function match_path(string $path, bool $whole = false): string
{
    $p = $whole ? $path : preg_replace('~;[^/]*~', '', substr($path, 0, strcspn($path, '#'))) ?? throw new \RuntimeException('reading a path: ' . preg_last_error_msg());
    $parts = explode('/', plain_path($p));
    $out = [];
    foreach ($parts as $s) {
        if ($s === '..') {
            array_pop($out);
        } elseif ($s !== '' && $s !== '.') {
            $out[] = $s;
        }
    }
    return '/' . implode('/', $out) . ($out && in_array($parts[count($parts) - 1], ['', '.', '..'], true) ? '/' : '');
}

function bot_category(?string $userAgent, ?string $acceptLanguage, array $wanted, array $lists = []): ?string
{
    $ua = strtolower(trim((string) $userAgent, " \t\n\r\v\f"));
    $has = static fn (array $list): bool => (bool) array_filter($list, static fn ($t) => $ua !== '' && str_contains($ua, $t));
    // First, so an attack tool that also claims to be a crawler is still an attack tool.
    if (in_array('attack_tool', $wanted, true) && $has($lists['attackTools'] ?? ATTACK_TOOLS)) {
        return 'attack_tool';
    }
    if (in_array('no_user_agent', $wanted, true) && $ua === '') {
        return 'no_user_agent';
    }
    if (in_array('script_client', $wanted, true) && $has($lists['scriptClients'] ?? SCRIPT_CLIENTS)) {
        return 'script_client';
    }
    if (in_array('fake_browser', $wanted, true) && str_starts_with($ua, 'mozilla/') && trim((string) $acceptLanguage) === '') {
        return 'fake_browser';
    }
    return null;
}

/** Bytes that are not UTF-8 become U+FFFD, one for each broken sequence. */
function utf8(string $s): string
{
    if (preg_match('//u', $s)) {
        return $s;
    }
    $whole = '[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}';
    $broken = '\xE0[\xA0-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]|\xED[\x80-\x9F]|\xF0[\x90-\xBF][\x80-\xBF]?|[\xF1-\xF3][\x80-\xBF]{1,2}|\xF4[\x80-\x8F][\x80-\xBF]?';
    return preg_replace("~(?:$whole)(*SKIP)(*FAIL)|$broken|[\\x80-\\xFF]~", "\u{FFFD}", $s) ?? throw new \RuntimeException('reading text: ' . preg_last_error_msg());
}

/**
 * A long query in stretches with a little of each again in the next, longer than any attack string: nothing hides behind
 * padding, and none of it costs much. Where one is cut, a letter stands for the rest: "&cat" of "&category=" is not the
 * command.
 *
 * @return string[]
 */
function stretches(string $s, int $size = 8_192, int $again = 512): array
{
    $n = strlen($s);
    if ($n <= $size) {
        return [$s];
    }
    $out = [];
    for ($i = 0; ; $i += $size - $again) {
        $last = $i + $size >= $n;
        $out[] = ($i > 0 ? 'z' : '') . substr($s, $i, $size) . ($last ? '' : 'z');
        if ($last) {
            // Of an address longer than any visitor's, eight from the start and the last one.
            return count($out) > 9 ? [...array_slice($out, 0, 8), end($out)] : $out;
        }
    }
}

/** The first $n characters. */
function cut(string $s, int $n): string
{
    if (strlen($s) <= $n) {
        return $s;
    }
    return preg_match("~^.{0,$n}~us", $s, $m) ? $m[0] : substr($s, 0, $n);
}

/** Percent-decoding that never gives up: what isn't a valid escape stays as it is, and the rest is still decoded. */
function decode_all(string $s): string
{
    $s = utf8($s);
    for ($i = 0; $i < 2; $i++) {
        $next = utf8(rawurldecode(strtr($s, '+', ' ')));
        if ($next === $s) {
            break;
        }
        $s = $next;
    }
    return $s;
}

/** Only ASCII and plain spaces, so that \b, \s, ^, $ and ignore-case mean the same in every language. Any other letter is U+007F. */
function fold(string $s): string
{
    $s = strtr(utf8($s), "\t\n\v\f\r", '     ');
    if (!preg_match('~[\x80-\xFF]~', $s)) {
        return $s;
    }
    $s = preg_replace('~[\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}]~u', ' ', $s);
    return preg_replace('~[^\x00-\x7F]~u', "\x7F", $s ?? '') ?? throw new \RuntimeException('reading text: ' . preg_last_error_msg());
}

/**
 * What the guard looks for: the lists that Doxa Cloud sent with the signed rules, else the basic ones. A pattern that PHP
 * can't read is left out, and a list with none left stays the basic one. PHP keeps compiled patterns in each of its
 * processes, so only the first request of a process pays for compiling.
 *
 * @param mixed $sent {attack: list<[name, pattern]>, body: list<[name, pattern]>, secret: list<pattern>}, patterns as text, all ignoring case
 * @return array{0: array<string, string>, 1: array<string>, 2: array<string, string>} attack patterns in the address, by
 *   name and number, secret paths, and attack patterns in what a request carries (Body.php)
 */
function compile_lists(mixed $sent): array
{
    if (!is_array($sent)) {
        return [ATTACK_PATTERNS, SECRET_PATHS, BODY_PATTERNS];
    }
    $read = static function (mixed $source): ?string {
        if (!is_string($source) || $source === '' || strlen($source) > 4_000) {
            return null;
        }
        foreach (['~', '#', '`', "\x01"] as $end) { // the first that the pattern itself doesn't use
            if (!str_contains($source, $end)) {
                $re = "$end$source{$end}i";
                return preg_match($re, '') === false ? null : $re;
            }
        }
        return null;
    };
    $list = static fn (mixed $l): array => is_array($l) ? array_slice(array_values($l), 0, 500) : [];
    $named = static function (mixed $l) use ($list, $read): array {
        $out = [];
        foreach ($list($l) as $i => $entry) {
            $name = is_array($entry) ? $entry[0] ?? null : null;
            if (is_string($name) && preg_match('~^[a-z_]{1,40}$~D', $name) && ($re = $read($entry[1] ?? null)) !== null) {
                $out["$name $i"] = $re; // several may have one name
            }
        }
        return $out;
    };
    set_error_handler(static fn (): bool => true); // the app's own would hear of a pattern that PHP can't read
    try {
        $attack = $named($sent['attack'] ?? null);
        $body = $named($sent['body'] ?? null);
        $secret = array_filter(array_map($read, $list($sent['secret'] ?? null)));
    } finally {
        restore_error_handler();
    }
    return [$attack ?: ATTACK_PATTERNS, $secret ?: SECRET_PATHS, $body ?: BODY_PATTERNS];
}

/**
 * The key of the first pattern that matches one of the texts, or null. preg_match answers false, not 0, when a text is too
 * much for it. That is never "no match": the pattern is tried again without the JIT and then on the text in pieces, the
 * others are still tried, and if none of them matches it is a fault, which the guard reports.
 *
 * @param array<string> $patterns
 */
function first_match(array $patterns, string ...$texts): string|int|null
{
    return first_found($patterns, ...$texts)[0] ?? null;
}

/** @return array{0: string|int, 1: string, 2: int, 3: int}|null the same, with the text it is in and where the match starts and ends */
function first_found(array $patterns, string ...$texts): ?array
{
    $fault = null;
    foreach ($patterns as $name => $re) {
        foreach ($texts as $text) {
            $hit = try_match($re, $text, 0, $m) ?? match_in_pieces($re, $text, $m);
            if ($hit) {
                return [$name, $text, $m[0][1], $m[0][1] + strlen($m[0][0])];
            }
            if ($hit === null) {
                $fault ??= "pattern $name: " . preg_last_error_msg();
            }
        }
    }
    return $fault === null ? null : throw new \RuntimeException($fault);
}

/** Whether the pattern matches from $from on, and where; null when the text is too much for it, without the JIT as well. */
function try_match(string $re, string $text, int $from = 0, ?array &$m = null): ?bool
{
    $hit = @preg_match($re, $text, $m, PREG_OFFSET_CAPTURE, $from);
    if ($hit === false) {
        $hit = @preg_match($re[0] . '(*NO_JIT)' . substr($re, 1), $text, $m, PREG_OFFSET_CAPTURE, $from);
    }
    return $hit === false ? null : (bool) $hit;
}

/** The same for a text that is too much at once: in pieces that overlap by half, smaller ones when those are too much too. */
function match_in_pieces(string $re, string $text, ?array &$m = null): ?bool
{
    $long = strlen($text);
    foreach ([32_768, 4_096, 512] as $size) {
        $failed = $long === 0;
        for ($from = 0; $from < $long && !($failed && $size > 512); $from = $next) {
            $to = min($long, $from + $size);
            $next = $to === $long ? $long : $to - intdiv($size, 2);
            $hit = try_match($re, substr($text, 0, $to), $from, $m); // from the start of the text, so that ^ and \b stay true
            $failed = $failed || $hit === null;
            if (!$hit) {
                continue;
            }
            if ($to === $long || $m[0][1] + strlen($m[0][0]) < $to) {
                return true;
            }
            // It ends where the piece does, so it may be only the cut that makes it match: look again from where it starts.
            $next = $m[0][1] > $from ? $m[0][1] : $next;
        }
        if (!$failed) {
            return false;
        }
    }
    return null;
}

/** How long a piece of an attack may be in an event, and how much of the text it is made from. */
const MAX_PIECE = 80;
const MAX_LOOK = 400;
const MAX_NEAR = 2_000;

/**
 * Text of an attack, folded, as it may leave the app: printable ASCII, short, and without what may be someone's. What is
 * hidden is hidden before the text is cut, so no half of it is left. After the name of a secret nothing is shown at all:
 * where a password ends can't be told. The same as shown in src/guard/behavior.ts.
 *
 * @return string|null null when something could not be hidden: then none of the text may leave
 */
function shown(string $folded): ?string
{
    try {
        $plain = @preg_replace('~[^\x20-\x7E]+~', '?', $folded);
        $out = $plain === null ? null : @preg_replace([
            '~(bearer|basic) +[a-z0-9._\~+/=-]+~i',
            '~((?:pass|pwd|secret|credential|token|key|auth|cookie|session|signature|card|cvv|cvc|pin|otp)[a-z0-9_-]*.{0,8}?(?:[:=>]|%3[ad])).*~i',
            '~[a-z0-9_.+-]+@[a-z0-9-]+\.[a-z0-9.-]+~i',
            '~[0-9](?:[ .-]?[0-9]){12,}~', // cards; an address has at most 12
            '~[0-9](?:[ -]?[0-9]){5,}~',
        ], ['$1 [hidden]', '$1[hidden]', '[hidden]', '[hidden]', '[hidden]'], substr($plain, 0, MAX_LOOK));
        $out = $out === null ? null : @preg_replace_callback('~[a-z0-9_+-]{12,}~i', static fn (array $m): string => strlen($m[0]) >= 40 || strpbrk($m[0], '0123456789') !== false ? '[hidden]' : $m[0], $out);
    } catch (\Throwable) {
        return null; // the app's own error handler may throw
    }
    if ($out === null) {
        return null;
    }
    // What was cut off above may have left half of something that would have been hidden: the end goes, back to what was.
    if (strlen($plain) > MAX_LOOK || strlen($folded) >= MAX_NEAR) {
        $hidden = strrpos($out, '[hidden]');
        $out = substr($out, 0, max(($hidden === false ? -1 : $hidden) + 8, strlen($out) - 100));
    }
    $out = trim($out, ' ');
    return strlen($out) > MAX_PIECE ? substr($out, 0, MAX_PIECE) . '...' : $out;
}

/**
 * The first pattern that is in any of the folded texts, with what it matched and what follows in the same field: the
 * attack is often in what comes after, as in ;cat /etc/passwd.
 *
 * @return array{0: string, 1: ?string}|null the kind of attack, and the piece as an event may hold it
 */
function first_attack(array $patterns, string ...$texts): ?array
{
    $hit = first_found($patterns, ...$texts);
    if ($hit === null) {
        return null;
    }
    [$name, $text, $from, $to] = $hit;
    $near = substr($text, $from, MAX_NEAR);
    $matched = min($to - $from, strlen($near));
    return [explode(' ', (string) $name)[0], shown(substr($near, 0, $matched + strcspn($near, '&"', $matched)))];
}

/** The attack pattern a request carries, if any. */
function attack_pattern(string $path, string $query = '', array $patterns = ATTACK_PATTERNS): ?string
{
    return attack_in($path, $query, $patterns)[0] ?? null;
}

/** @return array{0: string, 1: ?string}|null the attack in the address of a request, if any: its kind, and the piece that gives it away */
function attack_in(string $path, string $query = '', array $patterns = ATTACK_PATTERNS): ?array
{
    $raw = $path . '?' . $query;
    if (str_contains($raw, '%00')) {
        return ['null_byte', '%00'];
    }
    // Looked for before decoding, which would turn them into line ends that the patterns can't see.
    if (preg_match('~%0d%0a|%0a%0d|%0d%0d~i', $raw, $m)) {
        return ['crlf_injection', $m[0]];
    }
    return first_attack($patterns, fold(decode_all($raw)));
}

function is_secret_path(string $path, array $patterns = SECRET_PATHS): bool
{
    // Whoever writes a # in the request line gets the file before it from most apps.
    $read = str_contains($path, '#') ? [$path, substr($path, 0, strcspn($path, '#'))] : [$path];
    return first_match($patterns, ...array_map(static fn (string $p): string => fold(decode_all($p)), $read)) !== null;
}

/** @return string[] what is wrong with a config; empty when it is valid */
function validate(array $cfg): array
{
    $problems = [];
    if (!in_array($cfg['mode'] ?? null, ['shadow', 'enforce'], true)) {
        $problems[] = 'mode must be "shadow" or "enforce".';
    }
    $ids = [];
    if (!is_array($cfg['rules'] ?? [])) {
        return [...$problems, 'rules must be a list.'];
    }
    foreach ($cfg['rules'] ?? [] as $r) {
        if (!is_array($r)) {
            $problems[] = 'Every rule must be an object.';
            continue;
        }
        $rid = is_string($r['id'] ?? null) ? $r['id'] : '';
        if (!preg_match('~^[a-z0-9][a-z0-9_-]{0,62}$~D', $rid)) {
            $problems[] = "Rule id \"$rid\" must be lower-case letters, digits, - or _.";
        }
        if (isset($ids[$rid])) {
            $problems[] = "Rule id \"$rid\" is used twice.";
        }
        $ids[$rid] = true;
        // '#' as delimiter: the allowed characters include '~'.
        $path = static fn ($p) => is_string($p) && preg_match('#^/[A-Za-z0-9/_\-.~]*$#D', $p);
        switch ($r['kind'] ?? null) {
            case 'rate_limit':
                if (!rule_paths($r)) {
                    $problems[] = "Rule $rid: needs a path (or paths).";
                }
                if (array_filter(rule_paths($r), static fn ($p): bool => !$path($p))) {
                    $problems[] = "Rule $rid: path must start with / and use plain characters.";
                }
                if (!is_int($r['limit'] ?? null) || $r['limit'] < 1) {
                    $problems[] = "Rule $rid: limit must be a whole number above 0.";
                }
                if (!is_int($r['windowSec'] ?? null) || $r['windowSec'] < 1 || $r['windowSec'] > 86400) {
                    $problems[] = "Rule $rid: windowSec must be between 1 and 86400.";
                }
                if (isset($r['method']) && !(is_string($r['method']) && preg_match('~^[A-Z]{3,7}$~D', $r['method']))) {
                    $problems[] = "Rule $rid: method must be like POST.";
                }
                break;
            case 'block_ip':
                if (!is_array($r['ips'] ?? null) || !$r['ips']) {
                    $problems[] = "Rule $rid: ips must list at least one address.";
                }
                foreach ($r['ips'] ?? [] as $ip) {
                    if (!valid_net((string) $ip)) {
                        $problems[] = "Rule $rid: \"$ip\" is not an address or range.";
                    }
                }
                if (isset($r['until']) && until_time($r['until']) === null) {
                    $problems[] = "Rule $rid: until must be an ISO date.";
                }
                break;
            case 'bot':
                if (array_filter(rule_paths($r), static fn ($p): bool => !$path($p))) {
                    $problems[] = "Rule $rid: path must start with / and use plain characters.";
                }
                if (!is_array($r['block'] ?? null) || !$r['block'] || array_diff($r['block'], BOT_CATEGORIES)) {
                    $problems[] = "Rule $rid: block must list some of " . implode(', ', BOT_CATEGORIES) . '.';
                }
                break;
            case 'behavior':
                if (!is_array($r['watch'] ?? null) || !$r['watch'] || array_diff($r['watch'], SIGNALS)) {
                    $problems[] = "Rule $rid: watch must list some of " . implode(', ', SIGNALS) . '.';
                }
                foreach (['windowSec' => [10, 86400], 'banSec' => [10, 604800]] as $f => [$lo, $hi]) {
                    if (isset($r[$f]) && (!is_int($r[$f]) || $r[$f] < $lo || $r[$f] > $hi)) {
                        $problems[] = "Rule $rid: $f must be between $lo and $hi.";
                    }
                }
                foreach ($r['thresholds'] ?? [] as $k => $v) {
                    if (!in_array($k, SIGNALS, true) || !is_int($v) || $v < 1) {
                        $problems[] = "Rule $rid: thresholds.$k must be a signal with a whole number above 0.";
                    }
                }
                foreach ($r['allow'] ?? [] as $ip) {
                    if (!valid_net((string) $ip)) {
                        $problems[] = "Rule $rid: allow entry \"$ip\" is not an address or range.";
                    }
                }
                break;
            default:
                $problems[] = "Rule $rid: unknown kind.";
        }
    }
    if (!in_array($cfg['record'] ?? null, [null, 'flagged', 'all'], true)) {
        $problems[] = 'record must be "flagged" or "all".';
    }
    if (isset($cfg['sample']) && (!is_numeric($cfg['sample']) || $cfg['sample'] < 0 || $cfg['sample'] > 1)) {
        $problems[] = 'sample must be between 0 and 1.';
    }
    if (array_key_exists('exceptions', $cfg)) {
        array_push($problems, ...exception_problems($cfg['exceptions']));
    }
    $size = $cfg['size'] ?? null;
    if (array_key_exists('size', $cfg) && !(is_array($size) && is_int($size['maxMb'] ?? null) && $size['maxMb'] >= 1 && $size['maxMb'] <= 10_240 && in_array($size['over'] ?? null, ['block', 'report'], true))) {
        $problems[] = 'size must have maxMb, a whole number from 1 to 10240, and over, "block" or "report".';
    }
    if (array_key_exists('business', $cfg) && !is_bool($cfg['business'])) {
        $problems[] = 'business must be true or false.';
    }
    foreach (is_array($cfg['signatures'] ?? null) ? $cfg['signatures'] : [] as $name => $list) {
        $bad = !is_array($list) || count($list) > 500 || array_filter($list, static fn ($s): bool => !is_string($s) || $s === '' || strlen($s) > 64 || $s !== strtolower($s));
        if ($bad) {
            $problems[] = "signatures.$name must be up to 500 lower-case names of at most 64 characters.";
        }
    }
    return $problems;
}

/** @return string[] what is wrong with the calls the owner lets through */
function exception_problems(mixed $exceptions): array
{
    if (!is_array($exceptions) || !array_is_list($exceptions) || count($exceptions) > 100) {
        return ['exceptions must be a list of at most 100.'];
    }
    $problems = [];
    foreach ($exceptions as $e) {
        $id = is_array($e) && is_string($e['id'] ?? null) ? $e['id'] : '';
        if (!preg_match('~^[a-z0-9][a-z0-9_-]{0,62}$~D', $id)) {
            $problems[] = 'An exception needs an id of lower-case letters, digits, - or _.';
            continue;
        }
        // Given but empty is a mistake, never "every path" or "every address".
        $listed = static fn (string $k, callable $ok): bool => !array_key_exists($k, $e)
            || (is_array($e[$k]) && $e[$k] && count($e[$k]) <= 200 && !array_filter($e[$k], static fn ($s): bool => !is_string($s) || !$ok($s)));
        if (!is_array($e['skip'] ?? null) || !$e['skip'] || array_filter($e['skip'], static fn ($c): bool => !in_array($c, [...BOT_CATEGORIES, 'rate_limit', ...SIGNALS], true))) {
            $problems[] = "Exception $id: skip must list bot categories, signals or rate_limit.";
        } elseif (!isset($e['paths']) && !isset($e['ips']) && array_diff($e['skip'], SKIP_ANYWHERE)) {
            $problems[] = "Exception $id: only " . implode(', ', SKIP_ANYWHERE) . ' can be skipped for the whole app; give paths or ips.';
        }
        if (!$listed('paths', static fn (string $p): bool => (bool) preg_match('#^/[A-Za-z0-9/_\-.~]*$#D', $p))) {
            $problems[] = "Exception $id: paths must start with / and use plain characters.";
        }
        if (!$listed('ips', static fn (string $ip): bool => (bool) valid_net($ip))) {
            $problems[] = "Exception $id: ips must be addresses or ranges.";
        }
    }
    return $problems;
}

/** The largest request an app takes, unless its rules say otherwise, and what happens with a larger one. */
const DEFAULT_SIZE = ['maxMb' => 50, 'over' => 'block'];
const MB = 1_048_576;
/** What the events of a request that is too large name as its rule. */
const SIZE_RULE = ['id' => 'request-size', 'reason' => 'Requests larger than this app takes'];
/** The rule Doxa fills by itself with addresses attacking now. The owner's allow rules come before it, after every other block. */
const DOXA_BLOCKS = 'doxa-blocked-addresses';
/** What events say of the owner's own rules. */
const OWNER_BLOCK = 'Your own block rule';
const OWNER_ALLOW = 'Your own allow rule';

final class Decision
{
    /**
     * @param bool $failed the check itself failed, so the request was let through and nothing more is counted for it
     * @param string|null $allowed the owner's allow rule that let it through. Then only its size can still refuse it, and
     *   nothing it does is counted
     */
    public function __construct(public bool $block, public ?int $status = null, public ?int $retryAfter = null, public ?array $event = null, public bool $failed = false, public ?string $allowed = null)
    {
    }
}

final class Guard
{
    private array $cfg;
    private array $rules;
    public readonly string $mode;
    /** @var array{bytes: int, refuse: bool} the largest request the app takes, and whether a larger one is refused */
    public readonly array $limit;
    /** Whether the owner has the business check on: see Exchange.php. */
    public readonly bool $business;
    private array $size;
    /** @var callable|null */
    private $onEvent;
    /** @var callable|null */
    private $onRecord;
    /** @var callable|null */
    private $onBanned;
    /** @var callable */
    private $clock;
    private Store $store;
    /** Groups in the store: limits, behaviour and the codes of address checks, each of this app only. */
    private string $limits;
    private string $visitors;
    private string $codes;
    /** The owner's block and allow rules. One that can't be read is skipped, and the rest goes on. */
    private ?AccessRules $access;
    /** @var array<string, AddressSet> addresses blocked everywhere, by rule */
    private array $blocked = [];
    /** @var array<string, string> what this guard looks for; see compile_lists() */
    private array $attackPatterns;
    /** @var array<string> */
    private array $secretPaths;
    /** @var array<string, string> */
    private array $bodyPatterns;
    private array $metrics = ['checked' => 0, 'matched' => 0, 'blocked' => 0, 'wouldBlock' => 0, 'errors' => 0, 'allowed' => 0, 'byRule' => []];

    /**
     * @param callable|null $onBanned gets what there can be thousands of, so that $onEvent doesn't: requests refused only because
     *   their address is already banned or on a list of blocked ones, and what the owner's own rules did. Reporter sums them
     *   (Doxa\Shield does this for you). Without it, $onEvent gets the refusals other than of a banned address, one by one
     * @param string|null $app what keeps this app's counts and bans apart from those of others in the same store; see app_id()
     */
    public function __construct(array $cfg, ?callable $onEvent = null, ?callable $onRecord = null, ?Store $store = null, ?callable $clock = null, ?callable $onBanned = null, ?string $app = null)
    {
        $this->onBanned = $onBanned;
        $problems = validate($cfg);
        if ($problems) {
            throw new \InvalidArgumentException('Doxa guard config is not valid: ' . implode(' ', $problems));
        }
        $this->cfg = $cfg;
        $this->rules = $cfg['rules'] ?? [];
        $this->mode = $cfg['mode'];
        $this->business = ($cfg['business'] ?? false) === true;
        $this->size = $cfg['size'] ?? DEFAULT_SIZE;
        $this->limit = ['bytes' => $this->size['maxMb'] * MB, 'refuse' => $this->mode === 'enforce' && $this->size['over'] === 'block'];
        [$this->attackPatterns, $this->secretPaths, $this->bodyPatterns] = compile_lists($cfg['patterns'] ?? null);
        $this->onEvent = $onEvent;
        $this->onRecord = $onRecord;
        $this->store = $store ?? default_store();
        $this->clock = $clock ?? static fn (): float => microtime(true);
        $app ??= app_id();
        $this->limits = "rl-$app";
        $this->visitors = "bh-$app";
        $this->codes = "ac-$app";
        $this->access = array_key_exists('access', $cfg) ? new AccessRules($cfg['access']) : null;
    }

    /** The owner's block and allow rules this guard can't follow, and why. It reads every rule. @return list<string> */
    public function skippedRules(): array
    {
        return $this->access?->problems() ?? [];
    }

    /** Seconds, to the millisecond. */
    private function now(): float
    {
        return round(($this->clock)(), 3);
    }

    private static function iso(float $t): string
    {
        return gmdate('Y-m-d\TH:i:s', (int) $t) . sprintf('.%03dZ', (int) round(($t - (int) $t) * 1000));
    }

    /** @param bool $sum there can be thousands of it: see $onBanned */
    private function emit(array $event, bool $sum = false): void
    {
        try {
            $single = !$sum || ($this->onBanned === null && !in_array($event['action'], ['allowed', 'unsure'], true) && ($event['detail'] ?? null) !== 'banned');
            $sink = $single ? $this->onEvent : $this->onBanned;
            if ($sink) {
                $sink($event);
            }
        } catch (\Throwable) {
            // A broken sink must never break the app.
        }
    }

    /** Something in the guard itself went wrong. Said, so that it is not silent; the request goes through. */
    private function fault(\Throwable $e, string $ip, string $method, string $path, bool $sum = false): void
    {
        $this->metrics['errors']++;
        $this->emit(['at' => self::iso(microtime(true)), 'ruleId' => 'guard:error', 'action' => 'error', 'ip' => $ip, 'method' => substr(strtoupper($method), 0, 10), 'path' => cut($path, 200), 'reason' => cut('guard check failed open: ' . $e->getMessage(), 200)], $sum);
    }

    /**
     * Judge a request. Never throws: a fault lets the request through and is reported as one event.
     *
     * @param string $path as the visitor sent it, not decoded
     * @param string $body what the request carries, as text: see sent_text() and psr_body(). It is looked through for
     *   attacks and forgotten: an event holds only the short piece that gives an attack away, with secrets hidden. For a
     *   request of any length, see judge()
     * @param string|null $fingerprint the client's JA3 or JA4, from an edge you trust: see proxy_fingerprint(). An attack
     *   then bans that client at the address, not everyone who shares the address
     * @param Caller|null $caller how it came in, for the owner's block and allow rules: see sent_caller() and psr_caller().
     *   Without it no address is certain, so no allow rule applies
     */
    public function check(string $ip, string $method, string $path, string $query = '', ?string $userAgent = null, ?string $acceptLanguage = null, string $body = '', ?string $fingerprint = null, ?Caller $caller = null): Decision
    {
        $this->metrics['checked']++;
        $method = strtoupper($method);
        if ($this->access !== null && !$this->access->idle) {
            $own = $this->byOwner($this->access, $ip, $method, $path, $query, $userAgent, $acceptLanguage, $body, $caller ?? new Caller());
            if ($own !== null) {
                return $own;
            }
        }
        $fingerprint = clean_fingerprint($fingerprint);
        $fault = $skip = null;
        foreach ($this->rules as $rule) {
            try {
                $skip ??= $this->skipped($ip, $path);
                $hit = $this->decide($rule, $skip, $ip, $method, $path, $query, $userAgent, $acceptLanguage, $body, $fingerprint);
                if ($hit === null) {
                    continue;
                }
                [$d, $detail, $quiet] = $hit;
                return $this->caught($rule, $d, $ip, $method, $path, $detail, $hit[3] ?? null, $quiet, $this->toolIn($detail, $userAgent), fingerprint: $hit[4] ?? null);
            } catch (\Throwable $e) {
                $fault ??= $e; // the other rules still count
            }
        }
        if ($fault !== null) {
            $this->fault($fault, $ip, $method, $path);
        }
        return new Decision(false, failed: $fault !== null);
    }

    /** What the owner's own rules say of a request: refuse it, let it through, or nothing. Blocks come first, so they win. */
    private function byOwner(AccessRules $rules, string $ip, string $method, string $path, string $query, ?string $ua, ?string $lang, string $body, Caller $caller): ?Decision
    {
        try {
            $code = $rules->codeIn($path);
            if ($code !== null && $this->isFirst($code)) {
                $this->emit(['at' => self::iso($this->now()), 'ruleId' => 'address-check', 'action' => 'address_check', 'ip' => $ip, 'method' => $method, 'path' => CHECK_PATH, 'reason' => 'The address check from the dashboard', 'detail' => check_detail($code, $caller)]);
            }
        } catch (\Throwable $e) {
            $this->fault($e, $ip, $method, $path, true); // the owner's rules still hold
        }
        $asking = $rules->ask($ip, $method, $path, $query, $body, $caller, $this->now());
        foreach ($rules->blocks as $rule) {
            try {
                $hit = $asking->blocked($rule);
                if ($hit !== null) {
                    return $this->caught(['id' => $rule->r['id'], 'reason' => OWNER_BLOCK], new Decision(true, 403), $ip, $method, $path, $hit['detail'], quiet: true);
                }
            } catch (\Throwable $e) {
                $this->fault($e, $ip, $method, $path, true); // the other rules still hold
            }
        }
        try {
            $id = $asking->allowedBy();
            if ($id === null) {
                return null;
            }
            if (!$asking->sure()) {
                $this->letThrough($id, 'unsure', $ip, $method, $path);
                return null;
            }
            foreach ($this->rules as $rule) {
                if ($rule['kind'] === 'block_ip' && $rule['id'] !== DOXA_BLOCKS && $this->isBlocked($rule, $ip)) {
                    return $this->caught($rule, new Decision(true, 403), $ip, $method, $path, null, quiet: true);
                }
            }
            $this->letThrough($id, 'allowed', $ip, $method, $path, $this->noticed($ip, $method, $path, $query, $ua, $lang, $body));
            $this->metrics['allowed']++;
            return new Decision(false, allowed: $id);
        } catch (\Throwable $e) {
            $this->fault($e, $ip, $method, $path, true); // the normal checks apply
            return null;
        }
    }

    /** Each code of an address check is told once, by whichever of the app's processes sees it first: a second request with it is any other. */
    private function isFirst(string $code): bool
    {
        $first = false;
        $this->store->update($this->codes, $code, 86400, $this->now(), static function (?array $seen) use (&$first): ?array {
            $first = $seen === null;
            return $first ? ['told' => 1] : null;
        });
        return $first;
    }

    /** Write down what an allow rule did, or would have done. Of an ordinary request only that it came, not where it went. */
    private function letThrough(string $id, string $action, string $ip, string $method, string $path, array $more = []): void
    {
        $this->emit(['at' => self::iso($this->now()), 'ruleId' => $id, 'action' => $action, 'ip' => $ip, 'method' => $method, 'path' => isset($more['detail']) ? cut($path, 200) : '', 'reason' => OWNER_ALLOW] + $more, true);
    }

    /**
     * What Shield would have said of a request that the owner's allow rule lets through. Nothing is counted.
     *
     * @return array{detail?: string, matched?: string, tool?: string}
     */
    private function noticed(string $ip, string $method, string $path, string $query, ?string $ua, ?string $lang, string $body): array
    {
        $skip = $this->skipped($ip, $path);
        foreach ($this->behaviour() as $rule) {
            $rule = ['watch' => array_diff($rule['watch'], $skip)] + $rule;
            [, $detail, $matched] = $this->onItsFace($rule, $method, $path, $query) ?? [null, null, null];
            if ($detail === null) {
                [, $detail, , $matched] = $this->onBody($rule, $body) ?? [null, null, null, null];
            }
            if ($detail !== null) {
                return ['detail' => $detail] + ((string) $matched === '' ? [] : ['matched' => $matched]);
            }
        }
        foreach ($this->rules as $rule) {
            $detail = $rule['kind'] === 'bot' ? $this->decide($rule, $skip, $ip, $method, $path, $query, $ua, $lang, $body, null)[1] ?? null : null;
            if ($detail !== null) {
                return ['detail' => $detail] + array_filter(['tool' => $this->toolIn($detail, $ua)]);
            }
        }
        return [];
    }

    /** Which attack tool it was, for a bot rule that caught one. */
    private function toolIn(?string $detail, ?string $userAgent): ?string
    {
        return $detail === 'attack_tool' ? attack_tool($userAgent, $this->cfg['signatures']['attackTools'] ?? null) : null;
    }

    /** Count it, make its event, and refuse it when the guard is to. $watch: it is only to be reported, whatever the mode. */
    private function caught(array $rule, Decision $d, string $ip, string $method, string $path, ?string $detail, ?string $matched = null, bool $quiet = false, ?string $tool = null, bool $watch = false, ?string $fingerprint = null): Decision
    {
        $enforce = $this->mode === 'enforce' && !$watch;
        $this->metrics['matched']++;
        $this->metrics[$enforce ? 'blocked' : 'wouldBlock']++;
        $this->metrics['byRule'][$rule['id']] = ($this->metrics['byRule'][$rule['id']] ?? 0) + 1;
        $event = array_replace($this->event($rule, $ip, $method, $path, $detail), ['action' => $enforce ? 'blocked' : 'would_block']);
        $event += ($fingerprint === null ? [] : ['fingerprint' => $fingerprint]) + ($matched === null || $matched === '' ? [] : ['matched' => $matched]) + ($tool === null ? [] : ['tool' => $tool]);
        $this->emit($event, $quiet);
        if (!$enforce) {
            return new Decision(false, null, null, $event);
        }
        $d->event = $event;
        return $d;
    }

    /** What follows a long request while it is read: see Long.php. */
    public function follow(string $ip, string $method, string $path): Follow
    {
        return new Follow($this, $ip, strtoupper($method), $path);
    }

    /** @internal see Follow. A request this large: what is caught, if it is more than the app takes. Never throws. */
    public function judgeSize(int $bytes, string $ip, string $method, string $path): ?Decision
    {
        if ($bytes <= $this->limit['bytes']) {
            return null;
        }
        try {
            return $this->caught(SIZE_RULE, new Decision(true, 413), $ip, $method, $path, "too_large; over the limit of {$this->size['maxMb']} MB", watch: $this->size['over'] === 'report');
        } catch (\Throwable) {
            $this->metrics['errors']++;
            return null; // fail open, as check() does
        }
    }

    /** @internal see Follow. A stretch of what a request carries: what is caught in it. Never throws. */
    public function judgeText(string $text, string $ip, string $method, string $path): ?Decision
    {
        try {
            $skip = $this->skipped($ip, $path);
            foreach ($this->behaviour() as $rule) {
                $hit = in_array('attack_patterns', $skip, true) ? null : $this->onBody($rule, $text);
                if ($hit !== null) {
                    return $this->caught($rule, $hit[0], $ip, $method, $path, $hit[1], $hit[3]);
                }
            }
        } catch (\Throwable) {
            $this->metrics['errors']++;
        }
        return null;
    }

    private function event(array $rule, string $ip, string $method, string $path, ?string $detail): array
    {
        return ['at' => self::iso($this->now()), 'ruleId' => $rule['id'], 'action' => $this->mode === 'enforce' ? 'blocked' : 'would_block', 'ip' => $ip, 'method' => $method, 'path' => cut($path, 200), 'reason' => (string) ($rule['reason'] ?? '')]
            + ($detail === null ? [] : ['detail' => $detail]);
    }

    /**
     * Call when the response is known: feeds behaviour rules and, with record "all", keeps the request. Never throws.
     *
     * @param int|null $bytes how long the answer's body was, when that is known
     */
    public function record(string $ip, string $method, string $path, ?int $status = null, ?float $ms = null, ?string $userAgent = null, ?Decision $decision = null, ?int $bytes = null): void
    {
        $method = strtoupper($method);
        try {
            // Shield's own refusals are not the app's errors, and what the owner trusts is not counted.
            if (!($decision && ($decision->block || $decision->event || $decision->failed || $decision->allowed !== null))) {
                $skip = $this->skipped($ip, $path);
                foreach ($this->rules as $rule) {
                    $started = $rule['kind'] === 'behavior' ? $this->onResponse(['watch' => array_diff($rule['watch'], $skip)] + $rule, $ip, $path, $status) : null;
                    if ($started !== null) {
                        $this->emit($this->event($rule, $ip, $method, $path, $started));
                    }
                }
            }
        } catch (\Throwable $e) {
            $this->fault($e, $ip, $method, $path);
        }
        if (($this->cfg['record'] ?? 'flagged') !== 'all' || !$this->onRecord) {
            return;
        }
        $flagged = $decision && $decision->event;
        if (!$flagged && mt_rand() / mt_getrandmax() >= ($this->cfg['sample'] ?? 1)) {
            return;
        }
        try {
            $rec = ['at' => self::iso($this->now()), 'ip' => $ip, 'method' => $method, 'path' => cut($path, 200)];
            if ($status !== null) {
                $rec['status'] = $status;
            }
            if ($ms !== null) {
                $rec['ms'] = (int) round($ms);
            }
            if ($bytes !== null) {
                $rec['bytes'] = max(0, $bytes);
            }
            if ($userAgent) {
                $rec['userAgent'] = cut($userAgent, 200);
            }
            if ($flagged) {
                $rec['ruleId'] = $decision->event['ruleId'];
            }
            ($this->onRecord)($rec);
        } catch (\Throwable) {
            // A broken sink must never break the app.
        }
    }

    /**
     * Addresses banned right now, by any of the app's processes. With a fingerprint, only that client is banned there.
     *
     * @return list<array{ruleId: string, address: string, fingerprint?: string, until: string, strikes: int}>
     */
    public function banned(): array
    {
        $out = [];
        $t = $this->now();
        $ids = array_column($this->behaviour(), 'id');
        foreach ($this->store->all($this->visitors, $t) as $id => $s) {
            [$rule, $address, $fingerprint] = array_pad(explode('|', $id, 3), 3, null);
            if ($s['banUntil'] > $t && in_array($rule, $ids, true)) {
                $out[] = ['ruleId' => $rule, 'address' => $address] + ($fingerprint === null ? [] : ['fingerprint' => $fingerprint]) + ['until' => self::iso($s['banUntil']), 'strikes' => $s['strikes']];
            }
        }
        return $out;
    }

    /** Lift every ban at an address early, in every process: of the address itself, and of single clients there. */
    public function unban(string $ip): bool
    {
        $any = false;
        $t = $this->now();
        $keep = []; // for how long, by id
        foreach ($this->behaviour() as $rule) {
            $keep[self::visitor($rule, $ip)] = self::keepFor($rule);
        }
        // The store can't say which clients it has at an address: they are in other boxes than the address itself.
        foreach ($this->store->all($this->visitors, $t) as $id => $s) {
            $address = implode('|', array_slice(explode('|', $id, 3), 0, 2));
            if ($s['banUntil'] > $t && isset($keep[$address])) {
                $keep[$id] = $keep[$address];
            }
        }
        foreach ($keep as $id => $ttl) {
            // Looked at again, since the ban may have ended or changed by now.
            $this->store->update($this->visitors, $id, $ttl, $t, static function (?array $s) use ($t, &$any): ?array {
                if ($s === null || $s['banUntil'] <= $t) {
                    return null;
                }
                $any = true;
                return ['banUntil' => 0] + $s;
            });
        }
        return $any;
    }

    /** What this Guard object saw (for one request, where PHP starts afresh for each), and what the app has in force. */
    public function metrics(): array
    {
        return $this->metrics + ['bansActive' => count($this->banned()), 'rateKeys' => iterator_count($this->store->all($this->limits, $this->now()))];
    }

    private function behaviour(): array
    {
        return array_filter($this->rules, static fn (array $r): bool => $r['kind'] === 'behavior');
    }

    /** @return array{0: Decision, 1: ?string, 2: bool, 3?: ?string, 4?: ?string}|null the refusal, why, whether there can be thousands of it, the piece that gives an attack away, and the fingerprint when this is about the client */
    private function decide(array $rule, array $skip, string $ip, string $method, string $path, string $query, ?string $ua, ?string $lang, string $body, ?string $fingerprint): ?array
    {
        switch ($rule['kind']) {
            case 'block_ip':
                return $this->isBlocked($rule, $ip) ? [new Decision(true, 403), null, true] : null;
            case 'bot':
                if (rule_paths($rule) && !self::onPath($rule, $path)) {
                    return null;
                }
                $cat = bot_category($ua, $lang, array_values(array_diff($rule['block'], $skip)), $this->cfg['signatures'] ?? []);
                if ($cat !== null && $cat !== 'attack_tool' && in_array($method, ['GET', 'HEAD'], true)) {
                    foreach ($this->cfg['signatures']['trustedCrawlers'] ?? TRUSTED_CRAWLERS as $c) {
                        if (str_contains(strtolower((string) $ua), $c)) {
                            return null;
                        }
                    }
                }
                return $cat ? [new Decision(true, 403), $cat, false, null, $fingerprint] : null;
            case 'behavior':
                return $this->onRequest(['watch' => array_diff($rule['watch'], $skip)] + $rule, $ip, $method, $path, $query, $body, $fingerprint);
            default:
                if (in_array('rate_limit', $skip, true) || (isset($rule['method']) && $rule['method'] !== $method) || !(self::onPath($rule, $path) || (self::coversSignIn($rule) && is_sign_in_path($path)))) {
                    return null;
                }
                $t = $this->now();
                $this->store->update($this->limits, $rule['id'] . '|' . rate_key($ip), $rule['windowSec'], $t, static function (?array $c) use ($rule, $t, &$start, &$count): array {
                    [$start, $count] = $c === null || $t - $c[0] >= $rule['windowSec'] ? [$t, 0] : $c;
                    return [$start, ++$count];
                });
                if ($count <= $rule['limit']) {
                    return null;
                }
                return [new Decision(true, 429, max(1, (int) ceil($start + $rule['windowSec'] - $t))), null, false];
        }
    }

    /** Whether a block_ip rule has this address, however it is written, and has not ended. */
    private function isBlocked(array $rule, string $ip): bool
    {
        return !(isset($rule['until']) && until_time($rule['until']) <= $this->now()) && ($this->blocked[$rule['id']] ??= new AddressSet($rule['ips']))->lists($ip);
    }

    /** The checks the owner's exceptions skip for this call. */
    private function skipped(string $ip, string $path): array
    {
        $skip = [];
        foreach ($this->cfg['exceptions'] ?? [] as $e) {
            $from = !isset($e['ips']) || array_filter($e['ips'], static fn (string $n): bool => ip_in($ip, $n));
            if ($from && (!isset($e['paths']) || path_allowed($path, $e['paths']))) {
                array_push($skip, ...$e['skip']);
            }
        }
        return $skip;
    }

    private static function onPath(array $rule, string $path): bool
    {
        foreach (rule_paths($rule) as $p) {
            if (path_matches($path, $p)) {
                return true;
            }
        }
        return false;
    }

    /** A rule for both /login and /signin, as the starter's, is meant for sign-in wherever the app has it. */
    private static function coversSignIn(array $rule): bool
    {
        $paths = (array) ($rule['paths'] ?? []);
        return in_array('/login', $paths, true) && in_array('/signin', $paths, true);
    }

    private function exempt(array $rule, string $ip): bool
    {
        foreach ($rule['allow'] ?? [] as $n) {
            if (ip_in($ip, $n)) {
                return true;
            }
        }
        return empty($rule['banPrivate']) && is_private($ip);
    }

    /** How long an address is remembered: for its ban and window, and a day more, so that a repeat is known as one. */
    private static function keepFor(array $rule): int
    {
        return max($rule['windowSec'] ?? 600, MAX_BAN_SEC) + 86400;
    }

    /** What bans and counts are kept under: the address, or one client at it. */
    private static function visitor(array $rule, string $ip, ?string $fingerprint = null): string
    {
        return $rule['id'] . '|' . rate_key($ip) . ($fingerprint === null ? '' : "|$fingerprint");
    }

    /** Only reads, so that looking changes neither counts nor what goes first when a box is full. */
    private function isBanned(string $id, float $t): bool
    {
        return ($this->store->get($this->visitors, $id, $t)['banUntil'] ?? 0) > $t;
    }

    /**
     * Count one signal against a visitor(), in one step with every other request.
     *
     * @param string|null $page for not_found, which counts different pages
     * @return array{0: bool, 1: ?string} whether the visitor was banned already, and if this started a ban, what about it
     */
    private function count(array $rule, string $id, string $signal, ?string $page = null): array
    {
        $t = $this->now();
        $window = $rule['windowSec'] ?? 600;
        $limit = $rule['thresholds'][$signal] ?? DEFAULT_THRESHOLDS[$signal];
        $banned = false;
        $started = null;
        $this->store->update($this->visitors, $id, self::keepFor($rule), $t, static function (?array $s) use ($rule, $signal, $page, $t, $window, $limit, &$banned, &$started): array {
            $banned = $s !== null && $s['banUntil'] > $t;
            if ($s === null || ($t - $s['start'] >= $window && !$banned)) {
                $s = ['start' => $t, 'counts' => [], 'missing' => [], 'banUntil' => 0, 'strikes' => $s['strikes'] ?? 0];
            }
            if ($page !== null) {
                // A short fingerprint: the page may be long, and any bytes at all.
                if (count($s['missing']) < 1000) {
                    $s['missing'][substr(hash('sha256', $page), 0, 12)] = 1;
                }
                $n = count($s['missing']);
            } else {
                $n = $s['counts'][$signal] = ($s['counts'][$signal] ?? 0) + 1;
            }
            if ($n < $limit || $banned) {
                return $s;
            }
            $strikes = $s['strikes'] + 1;
            $seconds = (int) min(MAX_BAN_SEC, ($rule['banSec'] ?? 3600) * 2 ** ($strikes - 1));
            $length = $seconds >= 3600 ? round($seconds / 3600) . ' h' : round($seconds / 60) . ' min';
            $started = "banned for $length after $n " . preg_replace('/_/', ' ', $signal, 1) . ' in ' . round($window / 60) . ' min' . ($strikes > 1 ? " (repeat $strikes)" : '');
            return ['start' => $t, 'counts' => [], 'missing' => [], 'banUntil' => $t + $seconds, 'strikes' => $strikes];
        });
        return [$banned, $started];
    }

    /**
     * Bans in force, and requests that are attacks on their face. With a fingerprint those count against, and ban, that
     * client at the address. What the app answers (onResponse) always counts against the address: there the number of tries
     * is the attack, and a client that changes its fingerprint must not get a fresh count. A ban on the address is for every
     * client there.
     */
    private function onRequest(array $rule, string $ip, string $method, string $path, string $query, string $body, ?string $fingerprint): ?array
    {
        $exempt = $this->exempt($rule, $ip);
        $t = $this->now();
        if (!$exempt && $this->isBanned(self::visitor($rule, $ip), $t)) {
            return [new Decision(true, 403), 'banned', true];
        }
        $visitor = self::visitor($rule, $ip, $fingerprint);
        if (!$exempt && $fingerprint !== null && $this->isBanned($visitor, $t)) {
            return [new Decision(true, 403), 'banned', true, null, $fingerprint];
        }
        [$signal, $detail, $matched] = $this->onItsFace($rule, $method, $path, $query) ?? [null, null, null];
        if ($signal === null) {
            $hit = $this->onBody($rule, $body); // last, and never a step towards a ban: see Body.php
            return $hit === null ? null : [...$hit, $fingerprint];
        }
        [$banned, $started] = $exempt ? [false, null] : $this->count($rule, $visitor, $signal);
        if ($banned) {
            return [new Decision(true, 403), 'banned', true, null, $fingerprint]; // by another request, just now
        }
        return [new Decision(true, 403), $started === null ? $detail : "$detail; $started", false, $matched, $fingerprint];
    }

    /** What gives an attack away before the app answers. Nothing is counted. @return array{0: string, 1: string, 2: ?string}|null which signal it is, why, and the piece that gives it away */
    private function onItsFace(array $rule, string $method, string $path, string $query): ?array
    {
        if (in_array('attack_patterns', $rule['watch'], true)) {
            foreach (stretches($query) as $i => $part) {
                $found = attack_in($i === 0 ? $path : '', $part, $this->attackPatterns);
                if ($found !== null) {
                    return ['attack_patterns', ...$found];
                }
            }
        }
        if (in_array('secret_files', $rule['watch'], true) && is_secret_path($path, $this->secretPaths)) {
            return ['secret_files', 'secret_files', null];
        }
        if (in_array('odd_methods', $rule['watch'], true) && in_array($method, ODD_METHODS, true)) {
            return ['odd_methods', 'odd_methods', null];
        }
        return null;
    }

    private function onBody(array $rule, string $text): ?array
    {
        $found = $text !== '' && in_array('attack_patterns', $rule['watch'], true) ? body_attack($text, $this->bodyPatterns) : null;
        return $found === null ? null : [new Decision(true, 403), "$found[0]; in what was sent", false, $found[1]];
    }

    private function onResponse(array $rule, string $ip, string $path, ?int $status): ?string
    {
        // 404/410 (not found) and 405 (method not allowed: switching HTTP methods) both mean probing.
        $signal = match (true) {
            $status === 404, $status === 410, $status === 405 => 'not_found',
            $status === 401, $status === 403 => 'auth_failures',
            $status >= 500 => 'server_errors',
            default => null,
        };
        if ($signal === null || !in_array($signal, $rule['watch'], true) || $this->exempt($rule, $ip)) {
            return null;
        }
        if ($signal === 'not_found' && first_match([HARMLESS_404], fold($path)) !== null) {
            return null;
        }
        return $this->count($rule, self::visitor($rule, $ip), $signal, $signal === 'not_found' ? $path : null)[1];
    }
}

/** Doxa's mark on every block — its mark on the defence, and a plain deterrent to the attacker. */
const BLOCKED_BANNER = 'Secured by Doxa AI';

/**
 * The formal page Shield returns on every block. Self-contained — inline CSS, no external assets —
 * and only fixed strings go in: nothing from the request is echoed back. Byte-identical to the
 * TypeScript guard's blockPage (src/guard/index.ts) and every other Doxa guard.
 */
function block_page(?int $status): string
{
    $code = $status ?? 403;
    [$heading, $detail] = match ($status) {
        429 => ['Too many requests', 'Too many requests were received from your connection. Please wait a moment and try again.'],
        413 => ['File too large', 'What you sent is larger than this site accepts. Please try a smaller file.'],
        default => ['Access denied', 'Your request could not be completed.'],
    };
    return <<<HTML
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="robots" content="noindex, nofollow">
        <title>Request blocked · Secured by Doxa AI</title>
        <style>
        *{box-sizing:border-box}
        body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#0f1419;color:#e6e9ee;font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
        main{max-width:460px;width:100%;background:#171d25;border:1px solid #2a3340;border-radius:12px;padding:36px 32px;text-align:center}
        .code{font-size:13px;letter-spacing:.12em;text-transform:uppercase;color:#8b97a7;margin:0 0 8px}
        h1{font-size:24px;margin:0 0 12px;font-weight:600}
        p{margin:0 0 12px;color:#b4bdc9}
        .brand{margin-top:28px;padding-top:20px;border-top:1px solid #2a3340;font-size:14px;font-weight:600;letter-spacing:.02em;color:#e6e9ee}
        </style>
        </head>
        <body>
        <main role="main">
        <p class="code">Request blocked &middot; {$code}</p>
        <h1>{$heading}</h1>
        <p>{$detail}</p>
        <p>An automated security layer blocked this request. If you believe this is a mistake, contact the site owner.</p>
        <div class="brand">Secured by Doxa AI</div>
        </main>
        </body>
        </html>

        HTML;
}

/** The headers and the page of a refusal, for plain PHP. */
function send_block(Decision $d): void
{
    if (!headers_sent()) {
        http_response_code($d->status ?? 403);
        header('Content-Type: text/html; charset=utf-8');
        header('X-Secured-By: ' . BLOCKED_BANNER);
        if ($d->retryAfter) {
            header('Retry-After: ' . $d->retryAfter);
        }
    }
    echo block_page($d->status);
}

/**
 * The path and query of a request target, exactly as sent. Not parse_url(), which gives up on targets such as //login.
 * What follows a # is no part of the path that the app sees, so it goes with the query and is still looked at.
 *
 * @return array{0: string, 1: string}
 */
function split_target(string $target): array
{
    $target = preg_replace('~^[a-z][a-z0-9+.\-]*://[^/?#]*~i', '', $target) ?? $target;
    $n = strcspn($target, '?#');
    return [substr($target, 0, $n) ?: '/', substr($target, $n + 1)];
}

/**
 * This request's path and query, as sent. /index.php/login is /login to the app, so it is to the rules; the third is
 * the path just as it came, for path_allowed(), with what follows a # still in it.
 *
 * @return array{0: string, 1: string, 2: string}
 */
function request_target(): array
{
    $target = (string) ($_SERVER['REQUEST_URI'] ?? ($_SERVER['PHP_SELF'] ?? '/') . '?' . ($_SERVER['QUERY_STRING'] ?? ''));
    [$path, $query] = split_target($target);
    $sent = whole_path($target);
    $script = match_path((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    // Only when it names the file that runs: Apache can call the first folder of any address the script, and /actuator/env
    // must not be read as /env.
    $runs = basename($script) === strtolower(basename((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')));
    if ($runs && $script !== '/' && str_starts_with($plain = match_path($path), "$script/")) {
        $path = substr($plain, strlen($script));
    }
    return [$path, $query, $sent];
}

/** How the request came in that plain PHP is answering, for the owner's block and allow rules. */
function sent_caller(bool|int $trustProxy): Caller
{
    return new Caller(
        (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
        proxy_count($trustProxy),
        static fn (string $name): mixed => $_SERVER['HTTP_' . strtoupper(strtr($name, '-', '_'))] ?? null,
        static fn (): array => [as_sent($_SERVER['REQUEST_URI'] ?? null), []],
    );
}

/** The same for a PSR-7 request. What a middleware before this one made of its address or its method counts beside what was sent. */
function psr_caller(\Psr\Http\Message\ServerRequestInterface $request, bool|int $trustProxy): Caller
{
    $server = $request->getServerParams();
    return new Caller(
        (string) ($server['REMOTE_ADDR'] ?? ''),
        proxy_count($trustProxy),
        static fn (string $name): array => $request->getHeader($name),
        static fn (): array => [[$request->getUri()->getPath() ?: '/', ...as_sent($server['REQUEST_URI'] ?? null)], (array) ($server['REQUEST_METHOD'] ?? [])],
    );
}

/** The path and query of a PSR-7 request, as sent where the server says so. @return array{0: string, 1: string} */
function psr_target(\Psr\Http\Message\ServerRequestInterface $request): array
{
    $sent = $request->getServerParams()['REQUEST_URI'] ?? null;
    return is_string($sent) && $sent !== '' ? split_target($sent) : [$request->getUri()->getPath() ?: '/', $request->getUri()->getQuery()];
}

/** The refusal as a PSR-7 response. */
function psr_block(Decision $d, \Psr\Http\Message\ResponseFactoryInterface $responses): \Psr\Http\Message\ResponseInterface
{
    $response = $responses->createResponse($d->status ?? 403)
        ->withHeader('Content-Type', 'text/html; charset=utf-8')
        ->withHeader('X-Secured-By', BLOCKED_BANNER);
    if ($d->retryAfter) {
        $response = $response->withHeader('Retry-After', (string) $d->retryAfter);
    }
    $response->getBody()->write(block_page($d->status));
    return $response;
}

/**
 * Run the app. When the guard refuses the request while the app reads it (ReplayStream), the visitor gets the refusal,
 * whatever the app made of it.
 *
 * @param Decision|null $d what the guard said before, replaced when it refuses now
 */
function psr_handle(\Psr\Http\Message\ServerRequestInterface $request, \Psr\Http\Server\RequestHandlerInterface $handler, \Psr\Http\Message\ResponseFactoryInterface $responses, ?Decision &$d): \Psr\Http\Message\ResponseInterface
{
    $stream = $response = $thrown = null;
    try {
        $stream = $d === null ? null : $request->getBody();
    } catch (\Throwable) {
        // Then there is nothing to refuse later on.
    }
    try {
        $response = $handler->handle($request);
    } catch (\Throwable $thrown) {
    }
    if ($stream instanceof ReplayStream && $stream->refused !== null) {
        $d = $stream->refused;
        try {
            return psr_block($d, $responses);
        } catch (\Throwable) {
            // The app's own answer, then.
        }
    }
    return $response ?? throw $thrown;
}

/** Judge the request that plain PHP is answering. $text becomes what it carries, as far as the guard read it. */
function judge_sent(Guard $guard, string $ip, string $method, string $path, string $query, ?string $ua, ?string &$text = null, ?string $fingerprint = null, ?Caller $caller = null): Decision
{
    $language = isset($_SERVER['HTTP_ACCEPT_LANGUAGE']) ? (string) $_SERVER['HTTP_ACCEPT_LANGUAGE'] : null;
    return judge($guard, $guard->follow($ip, $method, $path), (int) ($_SERVER['CONTENT_LENGTH'] ?? $_SERVER['HTTP_CONTENT_LENGTH'] ?? 0),
        static function (string $body) use ($guard, $ip, $method, $path, $query, $ua, $language, $fingerprint, $caller, &$text): Decision {
            return $guard->check($ip, $method, $path, $query, $ua, $language, $text = $body, $fingerprint, $caller);
        }, sent(...));
}

/** Judge a PSR-7 request. $request becomes the one to hand on, and $text what it carries, as far as the guard read it. */
function judge_psr(Guard $guard, string $ip, string $method, string $path, string $query, ?string $ua, \Psr\Http\Message\ServerRequestInterface &$request, ?string &$text = null, ?string $fingerprint = null, ?Caller $caller = null): Decision
{
    $language = $request->getHeaderLine('Accept-Language') ?: null;
    return judge($guard, $guard->follow($ip, $method, $path), (int) $request->getHeaderLine('Content-Length'),
        static function (string $body) use ($guard, $ip, $method, $path, $query, $ua, $language, $fingerprint, $caller, &$text): Decision {
            return $guard->check($ip, $method, $path, $query, $ua, $language, $text = $body, $fingerprint, $caller);
        },
        static function () use (&$request): Sent {
            [$request, $sent] = psr_sent($request);
            return $sent;
        });
}

/** The status PHP answers with. An error that ended the script is a 500, also where PHP showed it and sent 200. */
function final_status(): ?int
{
    if (((error_get_last()['type'] ?? 0) & (E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR)) !== 0) {
        return 500;
    }
    $code = http_response_code();
    return is_int($code) ? $code : null;
}

/**
 * Plain PHP: call at the top of index.php. Refuses the request (and exits) when
 * Shield says so; otherwise records the response at the end. Set $trustProxy
 * only behind a proxy that adds to X-Forwarded-For: true for one, or how many there are (README.md, "Behind proxies").
 * $fingerprint, as ['header' => 'x-ja4', 'from' => ['10.0.0.0/8']], is for a TLS edge of your own: see proxy_fingerprint().
 * Never throws: when Shield itself fails, the request goes through.
 */
function protect(Guard $guard, bool|int $trustProxy = false, ?array $fingerprint = null): void
{
    try {
        $ip = client_address((string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''), (string) ($_SERVER['REMOTE_ADDR'] ?? ''), $trustProxy);
        $method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
        [$path, $query] = request_target();
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : null;
        $started = microtime(true);
        $d = judge_sent($guard, $ip, $method, $path, $query, $ua, fingerprint: sent_fingerprint($fingerprint), caller: sent_caller($trustProxy));
        if (!$d->block) {
            register_shutdown_function(static function () use ($guard, $ip, $method, $path, $ua, $d, $started): void {
                $guard->record($ip, $method, $path, final_status(), (microtime(true) - $started) * 1000, $ua, $d);
            });
            return;
        }
        $guard->record($ip, $method, $path, $d->status, 0.0, $ua, $d);
    } catch (\Throwable $e) {
        say('Doxa Shield passed a request through after an error: ' . $e->getMessage());
        return;
    }
    send_block($d);
    exit;
}
