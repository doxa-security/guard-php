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

const BOT_CATEGORIES = ['attack_tool', 'no_user_agent', 'script_client', 'fake_browser'];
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
 * Whether a path is opted out of guarding by one of these entries. It must be under the entry both as an app might read
 * it and just as it came: /admin/..%2fapi/payments can be read as /api/payments, but an app may still serve /admin.
 * A blank entry, such as an unset setting, opts nothing out; only "/" opts out the whole site.
 */
function path_allowed(string $path, array $entries): bool
{
    $sent = strtolower($path);
    foreach ($entries as $entry) {
        if (!is_string($entry) || trim($entry) === '') {
            continue;
        }
        $under = rtrim(match_path($entry), '/');
        if (path_matches($path, $entry) && ($sent === $under || str_starts_with($sent, "$under/"))) {
            return true;
        }
    }
    return false;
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
    $proxies = (int) $trustProxy;
    if ($proxies < 1) {
        return $direct;
    }
    $seen = array_map(static fn (string $x): string => (string) preg_replace('/^(?:(\d+\.\d+\.\d+\.\d+):\d+|\[([^\]]+)\](?::\d+)?)$/D', '$1$2', trim($x)), explode(',', (string) $forwarded));
    $seen = array_values(array_filter($seen, static fn (string $x): bool => $x !== ''));
    // Fewer than the proxies there are: this did not come through all of them.
    if (count($seen) < $proxies) {
        return $direct;
    }
    $seen = array_slice($seen, 0, count($seen) - $proxies + 1);
    foreach (array_reverse($seen) as $ip) {
        if ($ip === 'unknown' || !is_private($ip)) {
            return $ip;
        }
    }
    return $seen[count($seen) - 1];
}

/**
 * A path as the app is likely to read it, for matching against a rule: /AUTH, //auth, /%61uth, /./auth and
 * /x/../auth are all /auth. Only used to compare; events keep the path as it came.
 */
function match_path(string $path): string
{
    $p = (string) preg_replace('~;[^/]*~', '', $path);
    $p = (string) preg_replace_callback('/%([0-7][0-9a-fA-F])/', static fn (array $m): string => chr((int) hexdec($m[1])), $p);
    $p = strtr($p, '\\ABCDEFGHIJKLMNOPQRSTUVWXYZ', '/abcdefghijklmnopqrstuvwxyz');
    $parts = explode('/', $p);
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
        $next = preg_replace_callback('~(?:%[0-9a-f]{2})++~i', static fn (array $m): string => utf8(rawurldecode($m[0])), strtr($s, '+', ' ')) ?? throw new \RuntimeException('decoding: ' . preg_last_error_msg());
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
 * @param mixed $sent {attack: list<[name, pattern]>, secret: list<pattern>}, patterns as text, all ignoring case
 * @return array{0: array<string, string>, 1: array<string>} attack patterns by name and number, and secret paths
 */
function compile_lists(mixed $sent): array
{
    if (!is_array($sent)) {
        return [ATTACK_PATTERNS, SECRET_PATHS];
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
    $attack = $secret = [];
    set_error_handler(static fn (): bool => true); // the app's own would hear of a pattern that PHP can't read
    try {
        foreach ($list($sent['attack'] ?? null) as $i => $entry) {
            $name = is_array($entry) ? $entry[0] ?? null : null;
            if (is_string($name) && preg_match('~^[a-z_]{1,40}$~D', $name) && ($re = $read($entry[1] ?? null)) !== null) {
                $attack["$name $i"] = $re; // several may have one name
            }
        }
        $secret = array_filter(array_map($read, $list($sent['secret'] ?? null)));
    } finally {
        restore_error_handler();
    }
    return [$attack ?: ATTACK_PATTERNS, $secret ?: SECRET_PATHS];
}

/**
 * The key of the first pattern that matches, or null. preg_match answers false, not 0, when a text is too much for it.
 * That is never "no match": the pattern is tried again without the JIT, the others are still tried, and if none of them
 * matches it is a fault, which the guard reports.
 *
 * @param array<string> $patterns
 */
function first_match(array $patterns, string $text): string|int|null
{
    $fault = null;
    foreach ($patterns as $name => $re) {
        $hit = @preg_match($re, $text);
        if ($hit === false) {
            $hit = @preg_match($re[0] . '(*NO_JIT)' . substr($re, 1), $text);
        }
        if ($hit) {
            return $name;
        }
        if ($hit === false) {
            $fault ??= "pattern $name: " . preg_last_error_msg();
        }
    }
    return $fault === null ? null : throw new \RuntimeException($fault);
}

/** The attack pattern a request carries, if any. */
function attack_pattern(string $path, string $query = '', array $patterns = ATTACK_PATTERNS): ?string
{
    $raw = $path . '?' . $query;
    if (str_contains($raw, '%00')) {
        return 'null_byte';
    }
    // Looked for before decoding, which would turn them into line ends that the patterns can't see.
    if (preg_match('~%0d%0a|%0a%0d|%0d%0d~i', $raw)) {
        return 'crlf_injection';
    }
    $hit = first_match($patterns, fold(decode_all($raw)));
    return $hit === null ? null : explode(' ', $hit)[0];
}

function is_secret_path(string $path, array $patterns = SECRET_PATHS): bool
{
    return first_match($patterns, fold(decode_all($path))) !== null;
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
    foreach (is_array($cfg['signatures'] ?? null) ? $cfg['signatures'] : [] as $name => $list) {
        $bad = !is_array($list) || count($list) > 500 || array_filter($list, static fn ($s): bool => !is_string($s) || $s === '' || strlen($s) > 64 || $s !== strtolower($s));
        if ($bad) {
            $problems[] = "signatures.$name must be up to 500 lower-case names of at most 64 characters.";
        }
    }
    return $problems;
}

final class Decision
{
    /** @param bool $failed the check itself failed, so the request was let through and nothing more is counted for it */
    public function __construct(public bool $block, public ?int $status = null, public ?int $retryAfter = null, public ?array $event = null, public bool $failed = false)
    {
    }
}

final class Guard
{
    private array $cfg;
    private array $rules;
    public readonly string $mode;
    /** @var callable|null */
    private $onEvent;
    /** @var callable|null */
    private $onRecord;
    /** @var callable|null */
    private $onBanned;
    /** @var callable */
    private $clock;
    private Store $store;
    /** Groups in the store: limits and behaviour, each of this app only. */
    private string $limits;
    private string $visitors;
    /** @var array<string, string> what this guard looks for; see compile_lists() */
    private array $attackPatterns;
    /** @var array<string> */
    private array $secretPaths;
    private array $metrics = ['checked' => 0, 'matched' => 0, 'blocked' => 0, 'wouldBlock' => 0, 'errors' => 0, 'byRule' => []];

    /**
     * @param callable|null $onBanned gets every request refused only because its address is already banned. There can be
     *   thousands, so they are not sent to $onEvent; Reporter sums them (Doxa\Shield does this for you).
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
        [$this->attackPatterns, $this->secretPaths] = compile_lists($cfg['patterns'] ?? null);
        $this->onEvent = $onEvent;
        $this->onRecord = $onRecord;
        $this->store = $store ?? default_store();
        $this->clock = $clock ?? static fn (): float => microtime(true);
        $app ??= app_id();
        $this->limits = "rl-$app";
        $this->visitors = "bh-$app";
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

    private function emit(array $event, bool $banned = false): void
    {
        try {
            $sink = $banned ? $this->onBanned : $this->onEvent;
            if ($sink) {
                $sink($event);
            }
        } catch (\Throwable) {
            // A broken sink must never break the app.
        }
    }

    /** Something in the guard itself went wrong. Said, so that it is not silent; the request goes through. */
    private function fault(\Throwable $e, string $ip, string $method, string $path): void
    {
        $this->metrics['errors']++;
        $this->emit(['at' => self::iso(microtime(true)), 'ruleId' => 'guard:error', 'action' => 'error', 'ip' => $ip, 'method' => substr(strtoupper($method), 0, 10), 'path' => cut($path, 200), 'reason' => cut('guard check failed open: ' . $e->getMessage(), 200)]);
    }

    /**
     * Judge a request. Never throws: a fault lets the request through and is reported as one event.
     *
     * @param string $path as the visitor sent it, not decoded
     */
    public function check(string $ip, string $method, string $path, string $query = '', ?string $userAgent = null, ?string $acceptLanguage = null, string $body = ''): Decision
    {
        $this->metrics['checked']++;
        $method = strtoupper($method);
        $fault = null;
        foreach ($this->rules as $rule) {
            try {
                $hit = $this->decide($rule, $ip, $method, $path, $query, $userAgent, $acceptLanguage, $body);
                if ($hit === null) {
                    continue;
                }
                [$d, $detail, $quiet] = $hit;
                $enforce = $this->mode === 'enforce';
                $this->metrics['matched']++;
                $this->metrics[$enforce ? 'blocked' : 'wouldBlock']++;
                $this->metrics['byRule'][$rule['id']] = ($this->metrics['byRule'][$rule['id']] ?? 0) + 1;
                $event = $this->event($rule, $ip, $method, $path, $detail);
                if ($detail === 'attack_tool') {
                    $event['tool'] = attack_tool($userAgent, $this->cfg['signatures']['attackTools'] ?? null);
                }
                $this->emit($event, $quiet);
                if (!$enforce) {
                    return new Decision(false, null, null, $event);
                }
                $d->event = $event;
                return $d;
            } catch (\Throwable $e) {
                $fault ??= $e; // the other rules still count
            }
        }
        if ($fault !== null) {
            $this->fault($fault, $ip, $method, $path);
        }
        return new Decision(false, failed: $fault !== null);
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
            // Shield's own refusals are not the app's errors.
            if (!($decision && ($decision->block || $decision->event || $decision->failed))) {
                foreach ($this->rules as $rule) {
                    $started = $rule['kind'] === 'behavior' ? $this->onResponse($rule, $ip, $path, $status) : null;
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
     * Addresses banned right now, by any of the app's processes.
     *
     * @return list<array{ruleId: string, address: string, until: string, strikes: int}>
     */
    public function banned(): array
    {
        $out = [];
        $t = $this->now();
        $ids = array_column($this->behaviour(), 'id');
        foreach ($this->store->all($this->visitors, $t) as $id => $s) {
            [$rule, $address] = explode('|', $id, 2);
            if ($s['banUntil'] > $t && in_array($rule, $ids, true)) {
                $out[] = ['ruleId' => $rule, 'address' => $address, 'until' => self::iso($s['banUntil']), 'strikes' => $s['strikes']];
            }
        }
        return $out;
    }

    /** Lift a ban early, in every process. */
    public function unban(string $ip): bool
    {
        $any = false;
        $t = $this->now();
        foreach ($this->behaviour() as $rule) {
            $this->store->update($this->visitors, $rule['id'] . '|' . rate_key($ip), self::keepFor($rule), $t, static function (?array $s) use ($t, &$any): ?array {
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

    /** @return array{0: Decision, 1: ?string, 2: bool}|null the refusal, why, and whether it is only because of a ban */
    private function decide(array $rule, string $ip, string $method, string $path, string $query, ?string $ua, ?string $lang, string $body): ?array
    {
        switch ($rule['kind']) {
            case 'block_ip':
                if (isset($rule['until']) && until_time($rule['until']) <= $this->now()) {
                    return null;
                }
                foreach ($rule['ips'] as $n) {
                    if (ip_in($ip, $n)) {
                        return [new Decision(true, 403), null, false];
                    }
                }
                return null;
            case 'bot':
                if (rule_paths($rule) && !self::onPath($rule, $path)) {
                    return null;
                }
                $cat = bot_category($ua, $lang, $rule['block'], $this->cfg['signatures'] ?? []);
                if ($cat !== null && $cat !== 'attack_tool' && in_array($method, ['GET', 'HEAD'], true)) {
                    foreach ($this->cfg['signatures']['trustedCrawlers'] ?? TRUSTED_CRAWLERS as $c) {
                        if (str_contains(strtolower((string) $ua), $c)) {
                            return null;
                        }
                    }
                }
                return $cat ? [new Decision(true, 403), $cat, false] : null;
            case 'behavior':
                return $this->onRequest($rule, $ip, $method, $path, $query, $body);
            default:
                if ((isset($rule['method']) && $rule['method'] !== $method) || !self::onPath($rule, $path)) {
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

    private static function onPath(array $rule, string $path): bool
    {
        foreach (rule_paths($rule) as $p) {
            if (path_matches($path, $p)) {
                return true;
            }
        }
        return false;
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

    /**
     * Count one signal against an address, in one step with every other request.
     *
     * @param string|null $page for not_found, which counts different pages
     * @return array{0: bool, 1: ?string} whether the address was banned already, and if this started a ban, what about it
     */
    private function count(array $rule, string $ip, string $signal, ?string $page = null): array
    {
        $t = $this->now();
        $window = $rule['windowSec'] ?? 600;
        $limit = $rule['thresholds'][$signal] ?? DEFAULT_THRESHOLDS[$signal];
        $banned = false;
        $started = null;
        $this->store->update($this->visitors, $rule['id'] . '|' . rate_key($ip), self::keepFor($rule), $t, static function (?array $s) use ($rule, $signal, $page, $t, $window, $limit, &$banned, &$started): array {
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

    private function onRequest(array $rule, string $ip, string $method, string $path, string $query, string $body): ?array
    {
        $exempt = $this->exempt($rule, $ip);
        $t = $this->now();
        if (!$exempt && ($this->store->get($this->visitors, $rule['id'] . '|' . rate_key($ip), $t)['banUntil'] ?? 0) > $t) {
            return [new Decision(true, 403), 'banned', true];
        }
        $detail = $signal = null;
        // Capped, so a huge request can't cost much on every check.
        if (in_array('attack_patterns', $rule['watch'], true)) {
            $detail = attack_pattern($path, cut($query, 8_192), $this->attackPatterns) ?? ($body === '' ? null : attack_pattern('', cut($body, 16_384), $this->attackPatterns));
            $signal = $detail === null ? null : 'attack_patterns';
        }
        if ($signal === null && in_array('secret_files', $rule['watch'], true) && is_secret_path($path, $this->secretPaths)) {
            $detail = $signal = 'secret_files';
        }
        if ($signal === null && in_array('odd_methods', $rule['watch'], true) && in_array($method, ODD_METHODS, true)) {
            $detail = $signal = 'odd_methods';
        }
        if ($signal === null) {
            return null;
        }
        [$banned, $started] = $exempt ? [false, null] : $this->count($rule, $ip, $signal);
        if ($banned) {
            return [new Decision(true, 403), 'banned', true]; // by another request, just now
        }
        return [new Decision(true, 403), $started === null ? $detail : "$detail; $started", false];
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
        return $this->count($rule, $ip, $signal, $signal === 'not_found' ? $path : null)[1];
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
    $limited = $status === 429;
    $code = $limited ? 429 : ($status ?? 403);
    $heading = $limited ? 'Too many requests' : 'Access denied';
    $detail = $limited
        ? 'Too many requests were received from your connection. Please wait a moment and try again.'
        : 'Your request could not be completed.';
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
    $target = (string) preg_replace('~^[a-z][a-z0-9+.\-]*://[^/?#]*~i', '', $target);
    $n = strcspn($target, '?#');
    return [substr($target, 0, $n) ?: '/', substr($target, $n + 1)];
}

/**
 * This request's path and query, as sent. /index.php/login is /login to the app, so it is to the rules; the third is
 * the path just as it came, for path_allowed().
 *
 * @return array{0: string, 1: string, 2: string}
 */
function request_target(): array
{
    [$path, $query] = split_target((string) ($_SERVER['REQUEST_URI'] ?? ($_SERVER['PHP_SELF'] ?? '/') . '?' . ($_SERVER['QUERY_STRING'] ?? '')));
    $sent = $path;
    $script = match_path((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    // Only when it names the file that runs: Apache can call the first folder of any address the script, and /actuator/env
    // must not be read as /env.
    $runs = basename($script) === strtolower(basename((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')));
    if ($runs && $script !== '/' && str_starts_with($plain = match_path($path), "$script/")) {
        $path = substr($plain, strlen($script));
    }
    return [$path, $query, $sent];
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
 * Never throws: when Shield itself fails, the request goes through.
 */
function protect(Guard $guard, bool|int $trustProxy = false): void
{
    try {
        $ip = client_address((string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''), (string) ($_SERVER['REMOTE_ADDR'] ?? ''), $trustProxy);
        $method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
        [$path, $query] = request_target();
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : null;
        $started = microtime(true);
        $d = $guard->check($ip, $method, $path, $query, $ua, isset($_SERVER['HTTP_ACCEPT_LANGUAGE']) ? (string) $_SERVER['HTTP_ACCEPT_LANGUAGE'] : null);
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
