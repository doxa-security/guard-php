<?php

declare(strict_types=1);

namespace Doxa\Guard;

/*
 * The owner's own rules on who may come in. A block rule refuses addresses, pages, methods or a mix of them. An allow rule
 * trusts an address: Shield's checks, limits and bans don't stop it, but what it does is still written down. When both
 * match, the block wins.
 *
 * An address in a header can be made up by anyone. So an allow rule, and the "except" list of a block rule, count only when
 * the address is certain (AccessRules::sureOf): the app passed the address check, and the request came the way that was
 * checked. A rule with anything in it that this guard doesn't know is skipped whole, never followed in part, and never costs
 * the other rules. The same as src/guard/access.ts of the main guard, and the same cases (guards/shared-cases.json).
 *
 * PHP starts afresh for every request, and nearly every rule is about another address or another page. So a rule is first
 * held against the request just as it was sent, and read strictly only when it matches.
 */

/** Where the address check asks. Nothing answers there: the request goes on to the app like any other. */
const CHECK_PATH = '/.well-known/doxa-address-check/';
const ACCESS_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
/** Methods of ordinary visits: a block of these on every page, for everyone, would close the site. */
const ORDINARY_METHODS = ['GET', 'HEAD', 'POST', 'OPTIONS'];
/** The widest range that may be trusted, by the bytes of an address: 4,096 IPv4 addresses, or one IPv6 site. */
const WIDEST_TRUST = [4 => 20, 16 => 48];
const ACCESS_FIELDS = ['id', 'do', 'ips', 'paths', 'methods', 'except', 'until'];
/** Headers in which proxies, hosting companies and server software write a visitor's address. */
const ADDRESS_HEADERS = [
    'x-forwarded-for', 'x-real-ip', 'true-client-ip', 'x-client-ip', 'cf-connecting-ip', 'forwarded', 'cf-connecting-ipv6', 'fastly-client-ip', 'fly-client-ip', 'x-cluster-client-ip',
    'x-envoy-external-address', 'x-original-forwarded-for', 'x-appengine-user-ip', 'x-azure-clientip', 'do-connecting-ip', 'x-nf-client-connection-ip', 'client-ip', 'x-remote-ip', 'x-originating-ip',
];
/** Headers that name another page or method: some frameworks go by those instead. */
const PAGE_HEADERS = ['x-original-url', 'x-rewrite-url'];
const METHOD_HEADERS = ['x-http-method-override', 'x-http-method', 'x-method-override'];

/** What an adapter knows about how a request came in. */
final class Caller
{
    /**
     * @param string|null $peer who really connected, as the server says, never from a header
     * @param int|null $hops how many proxies in front of the app are trusted
     * @param \Closure|null $header fn(string $name): mixed, a header by its name in lower case: one text, or a list of every copy
     * @param \Closure|null $others fn(): array{0: list<string>, 1: list<string>}, the pages and the methods the app may take the
     *   request for besides the ones it is checked with: a framework makes its own of what was sent
     */
    public function __construct(public readonly ?string $peer = null, public readonly ?int $hops = null, private ?\Closure $header = null, private ?\Closure $others = null)
    {
    }

    /** A header as one text: every copy of it, joined with a comma. */
    public function header(string $name): string
    {
        $v = $this->header === null ? null : ($this->header)($name);
        return is_array($v) ? implode(',', array_filter($v, 'is_string')) : (is_string($v) ? $v : '');
    }

    /** @return array{0: list<string>, 1: list<string>} */
    public function others(): array
    {
        return $this->others === null ? [[], []] : ($this->others)();
    }
}

// ---- Addresses ----

/** An address in bytes, 4 or 16 of them, or null for one that not every guard would read the same. */
function strict_address(string $s): ?string
{
    $b = filter_var($s, FILTER_VALIDATE_IP) === false ? false : @inet_pton($s);
    if ($b === false) {
        return null;
    }
    // An IPv4 address inside an IPv6 one is that IPv4 address.
    return strlen($b) === 16 && str_starts_with($b, "\0\0\0\0\0\0\0\0\0\0\xFF\xFF") ? substr($b, 12) : $b;
}

/** The same for an address as it comes with a request: blanks around it and a zone after it are left out. */
function read_address(string $ip): ?string
{
    $ip = trim($ip, " \t\n\r\v\f");
    $zone = strpos($ip, '%');
    return strict_address($zone === false || strpbrk($ip, "\r\n") !== false ? $ip : substr($ip, 0, $zone));
}

/** An entry of a list, such as 203.0.113.0/24. @return array{0: string, 1: int}|null the address in bytes, and how many bits of it count */
function read_range(string $entry): ?array
{
    $parts = explode('/', $entry, 3);
    $at = strict_address($parts[0]);
    $bits = $parts[1] ?? null;
    if ($at === null || isset($parts[2]) || ($bits !== null && (!ctype_digit($bits) || strlen($bits) > 3 || ($bits[0] === '0' && $bits !== '0')))) {
        return null;
    }
    $all = strlen($at) * 8;
    // An IPv4 range written as IPv6: its first 96 bits are the same for all of them.
    $n = $bits === null ? $all : (int) $bits - ($all === 32 && str_contains($parts[0], ':') ? 96 : 0);
    return $n >= 0 && $n <= $all ? [$at, $n] : null;
}

/** The first bits of an address in bytes; the others of its last byte are 0. */
function first_bits(string $address, int $bits): string
{
    $rest = $bits & 7;
    return substr($address, 0, $bits >> 3) . ($rest === 0 ? '' : chr(ord($address[$bits >> 3]) & 0xFF00 >> $rest));
}

/**
 * A list of addresses and ranges, of any length. Most of a long list are plain IPv4 addresses, which can be written in only
 * one way: those are compared as text, and only the others are read, once.
 */
final class AddressSet
{
    /** @var array<int, array<int, array<string, true>>> what was read, by the bytes of an address and by how many bits count */
    private array $nets = [];
    /** @var array<int, list<string>> what could not be read */
    private array $rest = [];

    public function __construct(private array $entries)
    {
    }

    /** @param string|null $address in bytes: see read_address() */
    public function has(?string $address): bool
    {
        if ($address === null) {
            return false;
        }
        $size = strlen($address);
        if ($size === 4 && in_array(inet_ntop($address), $this->entries, true)) {
            return true;
        }
        foreach ($this->nets[$size] ??= $this->read($size) as $bits => $set) {
            if (isset($set[first_bits($address, $bits)])) {
                return true;
            }
        }
        return false;
    }

    /** The same for a block_ip rule. What that takes besides, such as 10.0.0.0/08, is compared as it always was. */
    public function lists(string $ip): bool
    {
        $address = read_address($ip);
        if ($this->has($address)) {
            return true;
        }
        foreach ($this->rest[strlen((string) $address)] ?? [] as $entry) {
            if (ip_in($ip, $entry)) {
                return true;
            }
        }
        return false;
    }

    private function read(int $size): array
    {
        $nets = [];
        foreach ($this->entries as $entry) {
            // Only what can hold an address of this size: a range, or an IPv4 address inside an IPv6 one (::ffff:203.0.113.7).
            if (!is_string($entry) || !(str_contains($entry, ':') ? $size === 16 || stripos($entry, 'ffff') !== false : $size === 4 && str_contains($entry, '/'))) {
                continue;
            }
            $range = read_range($entry);
            if ($range === null) {
                $this->rest[$size][] = $entry;
            } elseif (strlen($range[0]) === $size) {
                $nets[$range[1]][first_bits(...$range)] = true;
            }
        }
        return $nets;
    }
}

// ---- What a rule may say ----

/** When a rule ends, in seconds, or null for a date that not every guard reads the same. */
function end_of(mixed $until): ?float
{
    if (!is_string($until) || preg_match('~^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,3}))?Z$~D', $until, $m) !== 1) {
        return null;
    }
    [, $year, $month, $day, $hour, $minute, $second] = array_map('intval', $m);
    if (!checkdate($month, $day, $year ?: 4) || $hour > 23 || $minute > 59 || $second > 59) { // the year 0 has a 29 February, as 4 has
        return null;
    }
    return round((new \DateTimeImmutable(substr($until, 0, 19) . 'Z'))->getTimestamp() + (int) str_pad($m[7] ?? '', 3, '0') / 1000, 3);
}

/** Why a guard can't follow this rule, or null when it can. */
function access_problem(mixed $r): ?string
{
    if (!is_array($r) || ($r !== [] && array_is_list($r))) {
        return 'it is not a rule';
    }
    // Given but null, or empty, is a mistake, never "every address" or "every page".
    $listed = static fn (string $k, callable $ok): bool => !array_key_exists($k, $r)
        || (is_array($r[$k]) && $r[$k] && array_is_list($r[$k]) && count($r[$k]) <= 1_000 && !array_filter($r[$k], static fn ($s): bool => !is_string($s) || !$ok($s)));
    $trusted = static fn (string $s): bool => ($range = read_range($s)) !== null && $range[1] >= WIDEST_TRUST[strlen($range[0])];
    if (!is_string($r['id'] ?? null) || preg_match('~^[a-z0-9][a-z0-9_-]{0,62}$~D', $r['id']) !== 1) {
        return 'its id must be lower-case letters, digits, - or _';
    }
    $allow = ($r['do'] ?? null) === 'allow';
    if (!$allow && ($r['do'] ?? null) !== 'block') {
        return 'do must be "block" or "allow"';
    }
    foreach ($r as $k => $_) {
        if (!in_array($k, ACCESS_FIELDS, true)) {
            return 'this guard does not know "' . cut((string) $k, 40) . '"';
        }
    }
    if (!$listed('ips', $allow ? $trusted : static fn (string $s): bool => read_range($s) !== null)) {
        return $allow ? 'ips must be addresses, or ranges no wider than /20 (IPv4) or /48 (IPv6)' : 'ips must be addresses or ranges';
    }
    if (!$listed('paths', static fn (string $s): bool => preg_match('#^/[A-Za-z0-9/_\-.~]*$#D', $s) === 1)) {
        return 'paths must start with / and use plain characters';
    }
    if (array_key_exists('until', $r) && end_of($r['until']) === null) {
        return 'until must be a moment in UTC, such as 2027-01-31T12:00:00.000Z';
    }
    if ($allow) {
        return !isset($r['ips']) ? 'an allow rule needs an address'
            : (array_key_exists('methods', $r) || array_key_exists('except', $r) ? 'an allow rule has no methods and no except' : null);
    }
    if (!$listed('methods', static fn (string $s): bool => in_array($s, ACCESS_METHODS, true))) {
        return 'methods must be some of ' . implode(', ', ACCESS_METHODS);
    }
    if (!$listed('except', $trusted)) {
        return 'except must be addresses, or ranges no wider than /20 (IPv4) or /48 (IPv6)';
    }
    $everyPage = !isset($r['paths']) || in_array('/', array_map(page_key(...), $r['paths']), true);
    if (!isset($r['ips']) && $everyPage && (!isset($r['methods']) || array_intersect($r['methods'], ORDINARY_METHODS))) {
        return 'it would close the site for everyone';
    }
    return null;
}

// ---- Pages ----

/**
 * What an app reads of a page: what follows a ; or # both left out and kept, since in /x;%2f../admin an app that undoes %2f
 * first finds /admin.
 *
 * @return list<string>
 */
function read_page(string $page): array
{
    return strpbrk($page, ';#') === false ? [match_path($page)] : [match_path($page), match_path($page, true)];
}

/**
 * A page in every way an app may read it:
 *
 * - Once, and again for apps that undo %25 twice.
 * - Undone to the end before .. is worked out, as in /x/%252e/../admin.
 * - With .. never worked out: an app that goes by the first part of a path takes /admin/../x to what serves /admin.
 * - Up to a ? that was sent as %3f: some servers run /admin.php for /admin.php%3fx.
 *
 * @return array{0: list<string>, 1: bool} the forms, and whether they are all: undoing it a further time adds nothing
 */
function page_forms(string $path): array
{
    $forms = [];
    $last = [$path];
    for ($times = 0; ; $times++) {
        $next = [];
        foreach ($last as $p) {
            array_push($next, ...read_page($p));
        }
        $last = array_diff(array_unique($next), $forms);
        $settled = !$last;
        if ($settled || $times === 3) {
            break;
        }
        array_push($forms, ...$last);
    }
    if (str_contains($path, '%') || str_contains($path, '..')) {
        $plain = $path;
        for ($times = 0; $times < 3; $times++) {
            $plain = plain_path($plain);
            array_push($forms, $plain, answered(preg_replace('~;[^/]*~', '', substr($plain, 0, strcspn($plain, '?#')))), ...read_page($plain));
        }
        foreach ($forms as $form) {
            $forms[] = substr($form, 0, strcspn($form, '?'));
        }
        return [array_values(array_unique($forms)), $settled && plain_path($plain) === $plain];
    }
    return [$forms, $settled];
}

/** The pages a request is under, at most $depth parts deep: /admin/users.json is under /, /admin, /admin/users and itself. */
function pages_over(string $form, int $depth = PHP_INT_MAX): array
{
    $out = ['/'];
    $at = '';
    $end = strlen($form);
    for ($n = 0, $from = 1; $n < $depth && $from <= $end; $from = $to + 1) {
        $to = strpos($form, '/', $from);
        $to = $to === false ? $end : $to;
        // Without the blanks around it and the dots after it, which some servers leave out.
        $part = rtrim(ltrim(substr($form, $from, $to - $from), "\x00..\x20"), "\x00..\x20.");
        if ($part === '') {
            continue;
        }
        // /admin.json is /admin in many frameworks, whatever the ending. Only /v1.1 is not /v1: that dot stands in a number.
        $dot = strrpos($part, '.');
        if ($dot > 0 && !(ctype_digit($part[$dot - 1]) && ctype_digit($part[$dot + 1]))) {
            $out[] = "$at/" . substr($part, 0, $dot);
        }
        $out[] = $at .= "/$part";
        $n++;
    }
    return $out;
}

/** An entry of a rule as pages_over() writes pages. */
function page_key(string $entry): string
{
    if (strpbrk($entry, '.;%\\') === false && !str_contains($entry, '//') && !str_ends_with($entry, '/')) {
        return strtolower($entry); // as nearly every entry is written
    }
    $pages = pages_over(match_path($entry));
    return end($pages);
}

/** An entry of an allow rule as well_under() compares it. */
function allow_entry(string $entry): string
{
    return rtrim(match_path($entry), '/') ?: '/';
}

/**
 * Whether a page is under one of these entries, just as it came and in every way an app might read it.
 *
 * @param list<string> $entries as allow_entry() gives them
 */
function well_under(string $path, array $entries): bool
{
    [$forms, $settled] = page_forms($path);
    foreach ($settled && !str_contains($path, '#') ? $entries : [] as $e) {
        foreach ([strtolower($path), ...$forms] as $f) {
            if ($f !== $e && !str_starts_with($f, $e === '/' ? '/' : "$e/")) {
                continue 2;
            }
        }
        return true;
    }
    return false;
}

/** The path in the target of a request, with what follows a # still in it: some apps read that on. */
function whole_path(string $target): string
{
    $path = split_target($target)[0];
    $n = strcspn($target, '?#');
    return ($target[$n] ?? '') === '#' ? $path . substr($target, $n, strcspn($target, '?') - $n) : $path;
}

/** The same as a list, which is empty when the server doesn't say what the target was. @return list<string> */
function as_sent(mixed $target): array
{
    return is_string($target) && $target !== '' ? [whole_path($target)] : [];
}

// ---- What a request says ----

/** What a preg function gave. It gives false or null when a text is too much for it: a fault, never "nothing found". */
function answered(mixed $answer): mixed
{
    return $answer === false || $answer === null ? throw new \RuntimeException('reading a request: ' . preg_last_error_msg()) : $answer;
}

/** The pieces of a header with addresses in it, whatever its form: "1.2.3.4, 5.6.7.8", or Forwarded's for="[2001:db8::1]:443". */
function header_pieces(string $text): array
{
    return answered(preg_split('~[\s,;="[\]]+~', $text, -1, PREG_SPLIT_NO_EMPTY));
}

/**
 * Whether a header names this address. An IPv4 address counts whatever stands around it, such as a port that is none: server
 * software may cut that off and believe the rest.
 */
function names_address(string $text, string $address): bool
{
    answered(preg_match_all('~\d{1,3}(?:\.\d{1,3}){3}~', $text, $m));
    foreach ([...$m[0], ...header_pieces($text)] as $piece) {
        if (read_address($piece) === $address) {
            return true;
        }
    }
    return false;
}

/**
 * Whether a header holds something in the place of an address that can't be read plainly. Server software may still make an
 * address of it, as of 203.0.113.007 or 0xcb.0.113.7, so nobody can tell whose.
 */
function is_unreadable(string $header, string $text): bool
{
    if ($header === 'forwarded') {
        answered(preg_match_all('~for[ \t]{0,20}=[ \t]{0,20}"?\[?([^\s,;"\]]*)~i', $text, $m));
    }
    foreach ($m[1] ?? header_pieces($text) as $piece) {
        $plain = answered(preg_replace('~^(\d+\.\d+\.\d+\.\d+|):\d+$~D', '$1', $piece));
        if ($plain !== '' && strtolower($plain) !== 'unknown' && preg_match('~^_[^:]*+(?::[0-9]*+)?\z~', $plain) !== 1 && read_address($plain) === null) {
            return true;
        }
    }
    return false;
}

/** Whether a header of the request names who connected, or may do so. Then server software may have put a header's address in its place. */
function names_peer(Caller $caller, string $peer): bool
{
    foreach (ADDRESS_HEADERS as $name) {
        $text = $caller->header($name);
        if ($text !== '' && (names_address($text, $peer) || is_unreadable($name, $text))) {
            return true;
        }
    }
    return false;
}

/**
 * The methods that fields in this text ask for: _method=DELETE or "_method" : "DELETE". As a part of an upload a field has
 * headers of its own, and its value stands after the first empty line. That is looked for step by step and only ever
 * forwards: one pattern for all of it takes a time that grows with the square of the text, and whoever sends the text could
 * hold the app up with it.
 *
 * @return list<string>
 */
function methods_in(string $text): array
{
    answered(preg_match_all('~_method[^A-Za-z0-9_]++([A-Za-z]{3,7})~i', $text, $m));
    $out = $m[1];
    $text = str_replace('\\', '', $text); // some read name="\_method" as _method
    $from = 0;
    $after = static function (string $re) use ($text, &$from, &$m): bool {
        $hit = answered(preg_match($re, $text, $m, PREG_OFFSET_CAPTURE, $from)) === 1;
        $from = $hit ? $m[0][1] + strlen($m[0][0]) : $from;
        return $hit;
    };
    while ($after('~(?:name[*0-9]*+[ \t]*+=|content-id[ \t]*+:)[ \t\r\n]*+(?:[a-z0-9-]*+\'[a-z-]*+\')?["\']?_method~i') && $after('~\r?\n\r?\n~')) {
        if (answered(preg_match('~\G[ \t\r\n]*+([A-Za-z]{3,7})~', $text, $value, 0, $from)) === 1) {
            $out[] = $value[1];
        }
    }
    return $out;
}

/**
 * The method that a form asks for in a field which PHP itself calls _method: it makes _ of a dot and a blank in a name, and
 * leaves out what follows a zero byte, so .method and _method%00x are that field too.
 *
 * @return list<string>
 */
function method_fields(string $form): array
{
    $out = [];
    if (stripos($form, 'method') !== false) {
        @parse_str($form, $fields);
        foreach ($fields as $name => $value) {
            if (is_string($value) && strcasecmp((string) $name, '_method') === 0 && answered(preg_match('~^[ \t\r\n]*+([A-Za-z]{3,7})~', $value, $m)) === 1) {
                $out[] = $m[1];
            }
        }
    }
    return $out;
}

/** One of the owner's rules, with what of it was worked out for a request. */
final class AccessRule
{
    /** Null: every address. */
    public readonly ?AddressSet $ips;
    private ?AddressSet $except = null;
    /** @var array<string, true>|null */
    private ?array $pages = null;
    /** How deep the deepest of its pages is. */
    public int $depth = 0;
    /** Whether it can be followed; null before anyone asked. */
    public ?bool $good = null;
    private float|false|null $end = false;

    /** @param array $r as it was sent, so any of it may be wrong until $good is true */
    public function __construct(public readonly array $r)
    {
        $this->ips = is_array($r['ips'] ?? null) ? new AddressSet($r['ips']) : null;
    }

    public function has(string $field): bool
    {
        return isset($this->r[$field]);
    }

    /** Its pages as pages_over() writes them. @return array<string, true> */
    public function pages(): array
    {
        if ($this->pages === null) {
            $this->pages = [];
            foreach (is_array($this->r['paths']) ? $this->r['paths'] : [] as $p) {
                if (is_string($p)) {
                    $this->pages[page_key($p)] = true;
                    $this->depth = max($this->depth, substr_count($p, '/'));
                }
            }
        }
        return $this->pages;
    }

    /** Whether it is for one of these methods. GET is HEAD as well. */
    public function covers(array $methods): bool
    {
        $mine = $this->r['methods'];
        return (bool) array_intersect($methods, in_array('GET', $mine, true) ? [...$mine, 'HEAD'] : $mine);
    }

    public function spares(?string $address): bool
    {
        return isset($this->r['except']) && ($this->except ??= new AddressSet($this->r['except']))->has($address);
    }

    public function ended(float $now): bool
    {
        if ($this->end === false) {
            $this->end = end_of($this->r['until'] ?? null);
        }
        return $this->end !== null && $this->end <= $now;
    }
}

/** An app's access rules. */
final class AccessRules
{
    /** @var list<AccessRule> */
    public readonly array $blocks;
    /** @var list<AccessRule> */
    public readonly array $allows;
    /** Nothing to do for any request. */
    public readonly bool $idle;
    /** Whether the rules, and what is around them, are written as they must be. */
    private bool $readable;
    private array $rules;
    private ?int $hops;
    private AddressSet $proxies;
    private bool $replaced;
    /** @var list<string> */
    private array $codes;
    /** @var list<AccessRule> both kinds, in the order in which they came */
    private array $all = [];

    /** @param mixed $access array{hops?: int, proxies?: list<string>, replaced?: bool, check?: list<string>, rules?: list<array>} */
    public function __construct(private mixed $access)
    {
        $list = static fn (mixed $v): bool => is_array($v) && array_is_list($v);
        $a = is_array($access) && ($access === [] || !array_is_list($access)) ? $access : [];
        $this->readable = is_array($access) && ($access === [] || $a !== []);
        $hops = $a['hops'] ?? null;
        $hops = is_float($hops) && $hops >= 0 && $hops <= 20 && floor($hops) === $hops ? (int) $hops : $hops; // 1.0 in JSON is 1
        $this->hops = is_int($hops) && $hops >= 0 && $hops <= 20 ? $hops : null;
        $this->proxies = new AddressSet($list($a['proxies'] ?? null) ? $a['proxies'] : []);
        $this->replaced = ($a['replaced'] ?? null) === true;
        $codes = array_filter($list($a['check'] ?? null) ? $a['check'] : [], static fn ($c): bool => is_string($c) && preg_match('~^[a-z0-9]{20,64}$~D', $c) === 1);
        $this->codes = array_slice(array_values($codes), 0, 10);
        $this->rules = $list($a['rules'] ?? null) ? $a['rules'] : [];
        $blocks = $allows = [];
        foreach ($this->rules as $r) {
            $do = is_array($r) ? $r['do'] ?? null : null;
            if ($do === 'block') {
                $blocks[] = $this->all[] = new AccessRule($r);
            } elseif ($do === 'allow') {
                $allows[] = $this->all[] = new AccessRule($r);
            }
        }
        $this->blocks = $blocks;
        $this->allows = $allows;
        $this->idle = !$blocks && !$allows && !$this->codes;
    }

    /** What is skipped, and why. It reads every rule, so it is asked when rules are new and not for each request. @return list<string> */
    public function problems(): array
    {
        $out = $this->readable ? [] : ['The access rules could not be read.'];
        if (is_array($this->access) && array_key_exists('rules', $this->access) && $this->rules !== $this->access['rules']) {
            $out[] = 'The access rules could not be read.';
        }
        $ids = [];
        foreach ($this->rules as $r) {
            $id = is_array($r) && is_string($r['id'] ?? null) ? $r['id'] : null;
            $why = access_problem($r) ?? (isset($ids["=$id"]) ? 'its id is used twice' : null);
            if ($why === null) {
                $ids["=$id"] = true;
            } else {
                $out[] = 'Access rule ' . ($id === null ? '?' : cut($id, 63)) . " was skipped: $why.";
            }
        }
        return $out;
    }

    /** Whether this rule can be followed: nothing in it is wrong, and none before it that can be followed has its id. */
    public function follows(AccessRule $rule): bool
    {
        return $rule->good ??= access_problem($rule->r) === null && !$this->isTaken($rule);
    }

    private function isTaken(AccessRule $rule): bool
    {
        foreach ($this->all as $one) {
            if ($one === $rule) {
                break;
            }
            if (($one->r['id'] ?? null) === $rule->r['id'] && access_problem($one->r) === null) {
                return true;
            }
        }
        return false;
    }

    /** The code of an address check that asks for this page. */
    public function codeIn(string $path): ?string
    {
        $code = $this->codes && str_starts_with($path, CHECK_PATH) ? substr($path, strlen(CHECK_PATH)) : '';
        return in_array($code, $this->codes, true) ? $code : null;
    }

    /** @param string $method in capitals; $now in seconds */
    public function ask(string $ip, string $method, string $path, string $query = '', string $body = '', ?Caller $caller = null, float $now = 0): Asking
    {
        return new Asking($this, read_address($ip), $method, $path, $query, $body, $caller ?? new Caller(), $now);
    }

    /**
     * Whether the visitor can't have made this address up. The app must have passed the address check with the proxy setting
     * this copy has, and the request must have come the way that was checked: who connected, and every address after the
     * visitor's in X-Forwarded-For, are proxies on the list.
     */
    public function sureOf(?string $address, Caller $caller): bool
    {
        if ($this->hops === null || $caller->hops !== $this->hops || $address === null || is_private(inet_ntop($address))) {
            return false;
        }
        $peer = read_address((string) $caller->peer);
        if ($peer === null || (!$this->replaced && names_peer($caller, $peer))) {
            return false;
        }
        if ($this->hops === 0) {
            return $peer === $address;
        }
        $forwarded = forwarded_list($caller->header('x-forwarded-for'));
        $at = visitor_at($forwarded, $this->hops);
        if ($at < 0 || read_address($forwarded[$at]) !== $address || !$this->proxies->has($peer)) {
            return false;
        }
        foreach (array_slice($forwarded, $at + 1) as $proxy) {
            if (!$this->proxies->has(read_address($proxy))) {
                return false;
            }
        }
        return true;
    }
}

/** One request, held against the rules. What costs something is worked out only when a rule asks for it, and once. */
final class Asking
{
    /** @var array<int, array{0: int, 1: array<string, true>}> what its pages are under, and as deep as a rule asked for so far: 0 its own, 1 those its headers name */
    private array $under = [];
    /** @var list<string>|null */
    private ?array $own = null;
    /** @var list<string>|null */
    private ?array $methods = null;
    private ?bool $sure = null;

    public function __construct(private AccessRules $rules, private ?string $address, private string $method, private string $path, private string $query, private string $body, private Caller $caller, private float $now)
    {
    }

    /** Whether the visitor can't have made the address up. */
    public function sure(): bool
    {
        return $this->sure ??= $this->rules->sureOf($this->address, $this->caller);
    }

    /** Whether this block rule refuses the request. @return array{detail: ?string}|null unsure_address: it is on the except list, but it may be made up */
    public function blocked(AccessRule $rule): ?array
    {
        if ($rule->ips !== null && !$rule->ips->has($this->address)) {
            return null;
        }
        // The page itself first: whatever is wrong with a header, that one is closed.
        if ($rule->has('paths') && !array_intersect_key($pages = $rule->pages(), $this->under(0, $rule->depth)) && !array_intersect_key($pages, $this->under(1, $rule->depth))) {
            return null;
        }
        if (!$this->rules->follows($rule) || $rule->ended($this->now) || ($rule->has('methods') && !$rule->covers($this->ownMethods()) && !$rule->covers($this->allMethods()))) {
            return null;
        }
        if (!$rule->spares($this->address)) {
            return ['detail' => null];
        }
        return $this->sure() ? null : ['detail' => 'unsure_address'];
    }

    /** The id of the allow rule for this request, if any. */
    public function allowedBy(): ?string
    {
        foreach ($this->rules->allows as $rule) {
            if ($rule->ips?->has($this->address) && $this->rules->follows($rule) && !$rule->ended($this->now) && $this->isAllUnder($rule)) {
                return $rule->r['id'];
            }
        }
        return null;
    }

    private function isAllUnder(AccessRule $rule): bool
    {
        if (!$rule->has('paths')) {
            return true;
        }
        $entries = array_map(allow_entry(...), $rule->r['paths']);
        foreach ([...$this->ownPages(), ...$this->namedPages()] as $page) {
            if (!well_under($page, $entries)) {
                return false;
            }
        }
        return true;
    }

    /** Its page as the guard was asked about it, and as the server and the framework have it. */
    private function ownPages(): array
    {
        return array_unique([$this->path, ...$this->caller->others()[0]]);
    }

    /** The other pages a header names: some frameworks go there instead. */
    private function namedPages(): array
    {
        $out = [];
        foreach (PAGE_HEADERS as $name) {
            $text = $this->caller->header($name);
            foreach ($text === '' ? [] : [$text, ...explode(',', $text)] as $page) {
                $page = trim($page, " \t\n\r\v\f");
                $page === '' || $out[] = whole_path($page);
            }
        }
        return array_unique($out);
    }

    /** @return array<string, true> every page that these are under, in every way an app may read them */
    private function under(int $which, int $depth): array
    {
        if ($depth > ($this->under[$which][0] ?? 0)) {
            $out = [];
            foreach ($which === 0 ? $this->ownPages() : $this->namedPages() as $page) {
                foreach (page_forms($page)[0] as $form) {
                    $out += array_fill_keys(pages_over($form, $depth), true);
                }
            }
            $this->under[$which] = [$depth, $out];
        }
        return $this->under[$which][1] ?? [];
    }

    /** As it was sent, and as the framework reads it. */
    private function ownMethods(): array
    {
        return $this->own ??= [$this->method, ...array_map('strtoupper', $this->caller->others()[1])];
    }

    /** The methods a request can be taken for: its own, and those its headers, address or form ask for in its place. */
    private function allMethods(): array
    {
        if ($this->methods === null) {
            $all = $this->ownMethods();
            foreach (METHOD_HEADERS as $name) {
                array_push($all, ...answered(preg_split('~[^A-Za-z]+~', $this->caller->header($name), -1, PREG_SPLIT_NO_EMPTY)));
            }
            foreach ([...readings($this->query), ...readings($this->body)] as $text) {
                array_push($all, ...methods_in($text));
            }
            array_push($all, ...method_fields($this->query), ...method_fields($this->body));
            $this->methods = array_values(array_unique(array_map('strtoupper', $all)));
        }
        return $this->methods;
    }
}

/** What Doxa gets to hear of an address check: how this copy of the app saw the request that carried the code. */
function check_detail(string $code, Caller $caller): string
{
    $plain = static fn (string $s): string => answered(preg_replace('~[^\x20-\x7E]+~', '?', $s));
    $peer = read_address((string) $caller->peer);
    return "code=$code; peer=" . substr($plain((string) $caller->peer), 0, 60) . "; hops=$caller->hops; named=" . ($peer !== null && names_peer($caller, $peer) ? 'yes' : 'no')
        . '; platform=; forwarded=' . substr($plain($caller->header('x-forwarded-for')), -400);
}

/** What of a config's access rules is skipped, and why. */
function skipped_rules(array $cfg): array
{
    return array_key_exists('access', $cfg) ? (new AccessRules($cfg['access']))->problems() : [];
}
