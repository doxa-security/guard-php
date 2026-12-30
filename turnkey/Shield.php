<?php

declare(strict_types=1);

namespace Doxa;

use Doxa\Guard\ExchangeSender;
use Doxa\Guard\Guard;
use Doxa\Guard\RemoteRules;
use Doxa\Guard\Reporter;
use Doxa\Guard\Store;
use Psr\Http\Message\ResponseFactoryInterface;

use function Doxa\Guard\app_id;
use function Doxa\Guard\buffered_answer;
use function Doxa\Guard\client_address;
use function Doxa\Guard\default_log;
use function Doxa\Guard\default_store;
use function Doxa\Guard\file_sink;
use function Doxa\Guard\final_status;
use function Doxa\Guard\is_time;
use function Doxa\Guard\judge_sent;
use function Doxa\Guard\load_config;
use function Doxa\Guard\path_allowed;
use function Doxa\Guard\private_dir;
use function Doxa\Guard\proxy_count;
use function Doxa\Guard\proxy_fingerprint;
use function Doxa\Guard\request_target;
use function Doxa\Guard\say;
use function Doxa\Guard\send_block;
use function Doxa\Guard\sent_caller;
use function Doxa\Guard\sent_fingerprint;
use function Doxa\Guard\starter_config;
use function Doxa\Guard\valid_net;
use const Doxa\Guard\CHECK_PATH;

/**
 * Doxa Shield for a PHP app, with safe defaults. README.md has the whole story; in short:
 *
 *   - **It lets the request through when it fails itself.** A broken config, bad rules or any fault while checking never
 *     becomes an error page.
 *   - **Everyone is checked, signed in or not.** An attacker can sign in with a stolen password or simply register. `authed`
 *     is only a signal for the app's own use.
 *   - **It reads what each request carries** (forms, JSON, webhooks), inside the app, to look for attacks. Only the short
 *     piece that gives an attack away is kept and sent to Doxa, with secrets hidden. An attack there refuses that request
 *     and never bans the address. The app still gets every byte.
 *   - **The whole site is guarded.** `allow` is empty; it is meant only for a path whose real traffic trips a rule.
 *   - **The visitor's address comes from X-Forwarded-For**, counted from the end. `trustProxy` is how many proxies add to
 *     that header (default 1). The web server that runs PHP adds nothing, so don't count it, nor the proxies that Apache's
 *     mod_remoteip trusts: it takes them out of the header. Too high, and visitors can fake their address; too low, and
 *     Shield can block everyone behind a proxy.
 *   - **An attack bans the address**, or, where a TLS edge of your own passes on a JA3 or JA4, only that client at the
 *     address. `fingerprint` names the header and the proxies that write it: it is believed only on connections from them.
 *   - **Events go to a file**, never in the public folder; `report` takes another path or a function. With a `key` (or
 *     DOXA_KEY) they also go to Doxa, and the rules and the full attack patterns come from there, all once the visitor has
 *     their page: see afterResponse().
 *   - **It blocks from the first request.** A mode set here or in `config` wins over the dashboard both ways. With a key and
 *     no mode the dashboard decides, and Shield only records until the first verified rules; `cloudManaged` true puts the
 *     dashboard in charge anyway.
 *   - **The business check** follows the switch on the app's Shield tab: Doxa then also gets a summary of requests and
 *     answers, made in the app, without passwords, keys, cards and what people write (Exchange.php). `business` false
 *     keeps it off.
 *
 * Plain PHP, at the top of index.php:
 *   Doxa\Shield::make()->protect();
 * Slim, Mezzio, any PSR-15 app, and worker loops of your own:
 *   $app->add(Doxa\Shield::make()->psr15($responseFactory));
 * Laravel: see Doxa\Laravel\ShieldServiceProvider.
 */
final class Shield
{
    /** @var array<string, self> the newest for each folder, so that PHP that lives on doesn't keep every one it made */
    private static array $atEnd = [];
    /** @var array path prefixes that are not guarded; see path_allowed() */
    private array $allow = [];
    /** @var callable|null fn(mixed $request): bool */
    private $authed = null;
    private bool|int $trustProxy = 1;
    /** @var array{header: string, from: list<string>}|null */
    private ?array $fingerprint = null;
    /** @var callable|null fn(string $message): void */
    private $onError = null;
    private ?Reporter $reporter = null;
    /** For the business check. Null without Doxa Cloud, or when the app switched it off. */
    private ?ExchangeSender $exchanges = null;
    /** @var array{initial: array, key: string, url: ?string, keys: array, store: Store, managed: bool}|null */
    private ?array $cloud = null;
    /** @var callable|null fn(array $config): Guard */
    private $rebuild = null;
    private int $builtAt = 0;
    /** When the first request came that afterResponse() was not called for yet; 0 when there is none. */
    private int $waitingSince = 0;
    /** @var callable|null fn(?int $status): void, records the request that protect() let through */
    private $finish = null;
    private bool $finishesAtEnd = false;
    /** Shield caught something in this request, so it is hardly a visitor's. */
    private bool $flagged = false;
    /** An address check came in, and its owner is waiting for it. */
    private bool $checked = false;
    /** Null when the guard could not be built; the middleware then fails open. */
    private ?Guard $guard = null;

    private function __construct()
    {
    }

    /**
     * Build a Shield. Every option is optional and has a safe default.
     *
     * @param array{
     *   mode?: 'shadow'|'enforce',
     *   allow?: list<string>,
     *   authed?: callable,
     *   trustProxy?: bool|int,
     *   fingerprint?: array{header: string, from: list<string>},
     *   config?: array|string,
     *   key?: ?string,
     *   cloud?: bool,
     *   cloudManaged?: bool,
     *   business?: false,
     *   doxaUrl?: ?string,
     *   keys?: array,
     *   spoolDir?: string,
     *   report?: callable|string|false|null,
     *   logDir?: string,
     *   onRecord?: callable,
     *   onError?: callable,
     *   store?: Store
     * } $options
     */
    public static function make(array $options = []): self
    {
        $self = new self();
        $self->onError = is_callable($options['onError'] ?? null) ? $options['onError'] : null;
        $self->authed = is_callable($options['authed'] ?? null) ? $options['authed'] : null;
        $self->trustProxy = array_key_exists('trustProxy', $options) && (is_bool($options['trustProxy']) || is_int($options['trustProxy']))
            ? $options['trustProxy']
            : 1;
        $self->fingerprint = $self->fingerprintSource($options['fingerprint'] ?? null);
        $self->allow = (array) ($options['allow'] ?? []);
        try {
            $self->guard = $self->build($options);
        } catch (\Throwable $e) {
            // Fail-open: a guard that cannot be built must not stop the app from serving.
            $self->guard = null;
            $self->report('Doxa Shield is passing every request through: ' . $e->getMessage());
        }
        if ($self->reporter !== null) {
            if (self::$atEnd === []) {
                // Twice, to come after what the app itself does at the end: that may still add to the page.
                register_shutdown_function(static function (): void {
                    register_shutdown_function(static fn () => array_walk(self::$atEnd, static function (self $s): void {
                        $s->afterResponse();
                        $s->exchanges?->stop();
                    }));
                });
            }
            self::$atEnd[$self->reporter->dir] = $self;
        }
        return $self;
    }

    /** The setting, or null when it is not set (in Laravel's config it is there but empty) or can't be used. */
    private function fingerprintSource(mixed $f): ?array
    {
        if ($f === null || (is_array($f) && empty($f['header']) && empty($f['from']))) {
            return null;
        }
        $usable = is_array($f) && is_string($f['header'] ?? null) && $f['header'] !== '' && is_array($f['from'] ?? null) && $f['from'];
        if (!$usable || array_filter($f['from'], static fn ($n): bool => !is_string($n) || !valid_net($n))) {
            $this->report('Ignored ' . ($usable ? 'a part of ' : '') . 'the fingerprint setting; it must have a header, and from, a list of addresses or ranges of your proxies.');
        }
        return $usable ? $f : null;
    }

    /** @param array<string,mixed> $o */
    private function build(array $o): Guard
    {
        $store = ($o['store'] ?? null) instanceof Store ? $o['store'] : null;

        $cfg = $o['config'] ?? null;
        if (is_string($cfg)) {
            $cfg = load_config($cfg);
        }
        $key = $o['key'] ?? (getenv('DOXA_KEY') ?: null);
        $key = is_string($key) && trim($key) !== '' ? trim($key) : null;
        $cloud = $key !== null && ($o['cloud'] ?? true);

        $mode = $o['mode'] ?? null;
        $mode = $mode === '' ? null : $mode;
        $ownMode = is_array($cfg) ? ($cfg['mode'] ?? null) : null;
        if (!is_array($cfg)) {
            $cfg = starter_config();
        }
        if (in_array($mode, ['shadow', 'enforce'], true)) {
            $cfg['mode'] = $mode;
        } elseif ($ownMode === null) {
            // Nobody chose a mode: block. Except where the dashboard is in charge, which must never block before
            // its verified rules arrive, and where the setting is a typo, which must not switch blocking on.
            $cfg['mode'] = $mode === null && !$cloud ? 'enforce' : 'shadow';
        }
        // A mode that was chosen here wins over the dashboard, both ways.
        $managed = (bool) ($o['cloudManaged'] ?? ($mode === null && $ownMode === null));
        if ($mode !== null && !in_array($mode, ['shadow', 'enforce'], true)) {
            $this->report('Ignored an unknown mode ' . json_encode($mode) . '; it must be "shadow" or "enforce".');
        }
        $url = is_string($o['doxaUrl'] ?? null) ? $o['doxaUrl'] : null;
        $store ??= default_store();
        $app = app_id($key);
        if ($cloud) {
            $this->cloud = ['initial' => $cfg, 'key' => $key, 'url' => $url, 'keys' => $o['keys'] ?? RemoteRules::DOXA_SHIELD_KEYS, 'store' => $store, 'managed' => $managed];
            $cfg = $this->cloudRules(PHP_INT_MAX); // those fetched before; new ones only after the response
        }

        $report = $o['report'] ?? null;
        if ($report === false) {
            $report = null;
        } elseif ($report === null) {
            $path = isset($o['logDir']) ? self::absolute(rtrim((string) $o['logDir'], '/\\') . DIRECTORY_SEPARATOR . 'shield-events.jsonl') : default_log($app);
            if ($path === null) {
                $this->report('Doxa Shield keeps no file of what it catches: there is no folder for it outside the public one. Set report to a file.');
            }
            $report = $path === null ? null : file_sink($path);
        } elseif (is_string($report)) {
            $report = file_sink($path = self::absolute($report));
        } elseif (!is_callable($report)) {
            $report = null;
        }

        $onRecord = is_callable($o['onRecord'] ?? null) ? $o['onRecord'] : null;

        $own = private_dir();
        $spool = isset($o['spoolDir']) ? self::absolute((string) $o['spoolDir'])
            : ($own === null ? null : $own . DIRECTORY_SEPARATOR . 'spool-' . substr(hash('sha256', implode('|', [$app, $url, $path ?? ''])), 0, 16));
        if ($spool === null && ($report !== null || $cloud)) {
            $this->report('Doxa Shield has no private folder in ' . sys_get_temp_dir() . ' to keep things in between requests, so it fetches no rules, reports nothing to Doxa and does not count what a banned address is refused. Set spoolDir to a folder outside the public one.');
        } elseif ($report !== null || $cloud) {
            $this->reporter = new Reporter(
                $spool,
                $cloud ? $key : null,
                RemoteRules::cloudEventsUrl($url),
                $report,
                $this->onError ?? static function (string $m): void { error_log($m); },
            );
        }
        if ($this->reporter !== null && $cloud && ($o['business'] ?? true) !== false) {
            $this->exchanges = new ExchangeSender($spool, $key, ExchangeSender::url($url), fn (): bool => $this->guard?->business === true, $app);
        }
        $onEvent = function (array $e) use ($report): void {
            $this->flagged = true;
            $this->checked = $this->checked || $e['action'] === 'address_check';
            $this->reporter?->add($e);
            $e['action'] !== 'address_check' && $report && $report($e); // that one is between the app and Doxa
        };
        // Without a reporter there is nothing that could sum them.
        $onBanned = $this->reporter === null ? null : function (array $e): void {
            $this->flagged = $this->flagged || !in_array($e['action'], ['allowed', 'unsure'], true); // that is a visitor the owner trusts
            $this->reporter->add($e, true);
        };
        $this->rebuild = static fn (array $rules): Guard => new Guard($rules, $onEvent, $onRecord, $store, null, $onBanned, $app);
        $this->builtAt = time();
        try {
            $guard = ($this->rebuild)($cfg);
            // Of rules that came from Doxa this is said when they are new: see refreshRules().
            if (isset($cfg['access']) && ($this->cloud === null || $cfg === $this->cloud['initial']) && ($this->onError !== null || is_time("access rules $app"))) {
                array_map($this->report(...), $guard->skippedRules());
            }
            return $guard;
        } catch (\Throwable $e) {
            if ($this->cloud === null) {
                throw $e;
            }
            $this->report('Doxa Shield uses its first rules, since those it kept from Doxa are not valid: ' . $e->getMessage());
            return ($this->rebuild)($this->cloud['initial']);
        }
    }

    /** The rules from Doxa; on any trouble the last good ones, or those Shield started with. */
    private function cloudRules(int $refreshSec, ?callable $onError = null, ?callable $onSkipped = null): array
    {
        $c = $this->cloud;
        return RemoteRules::loadCloud(initial: $c['initial'], appKey: $c['key'], keys: $c['keys'], doxaUrl: $c['url'], store: $c['store'], refreshSec: $refreshSec, allowRemoteEnforce: $c['managed'], onError: $onError, trust: $this->proxies(), onSkipped: $onSkipped);
    }

    /**
     * Send what was caught, and fetch new rules, when it is time to: at most every 15 seconds and about every minute.
     * Runs by itself at the end of the request, once the visitor's connection is closed (PHP-FPM, FrankenPHP,
     * LiteSpeed), and Laravel calls it after every response. In a worker loop of your own (RoadRunner, Swoole), call
     * it after each response is sent; if nothing does, a request does it about once a minute, before it is answered.
     *
     * Where PHP cannot close the connection first (Apache's mod_php), a request Shield caught carries the
     * report, so an attacker waits for it and not a visitor; what is left over goes with the next rules. Never throws.
     */
    public function afterResponse(): void
    {
        $this->waitingSince = 0;
        $this->finishRequest(true);
        $this->catchUp(true);
    }

    /** @param bool $answered the response has been sent, so the connection may be closed */
    private function catchUp(bool $answered): void
    {
        $reporter = $this->reporter;
        if ($reporter === null) {
            return;
        }
        try {
            $send = $this->checked || $reporter->due();
            $this->checked = false;
            if ($this->cloud === null) {
                $send && $reporter->run(); // only to the app's own sink, so nothing to wait for
                return;
            }
            $caught = $this->flagged;
            $this->flagged = false;
            $rules = time() >= ($reporter->state()['rules'] ?? 0);
            $early = !$answered || self::canFinishEarly();
            $send = $send && ($early || $caught || $rules);
            $tell = $this->exchanges !== null && ($early ? $this->exchanges->waiting() : $rules);
            if (!$early && !$rules) {
                $this->exchanges?->settle();
            }
            if (!$send && !$rules && !$tell) {
                return;
            }
            if ($answered) {
                self::finishResponse();
            }
            if ($rules) {
                $this->refreshRules($reporter);
            }
            if ($send) {
                $reporter->run();
            }
            if ($tell) {
                $this->exchanges->run(!$early); // else there is no telling when the next chance comes
            }
        } catch (\Throwable) {
            // Reporting must never break the app.
        }
    }

    /** Send what is waiting now, for a script or a worker that is about to stop. */
    public function flush(): void
    {
        try {
            $this->reporter?->run();
            $this->exchanges?->run(true);
        } catch (\Throwable) {
        }
    }

    private function refreshRules(Reporter $reporter): void
    {
        if (!$reporter->claim('rules', 60)) { // first, so a slow Doxa is asked once and not by every request
            return;
        }
        $failed = false;
        $this->cloudRules(0, static function (string $m) use ($reporter, &$failed): void {
            $failed = true;
            $reporter->warn($m);
        }, $this->report(...));
        if (!$failed) {
            $reporter->remember(['rules' => time() + 50 + random_int(0, 10)]); // so that many servers do not all ask at once
        }
        $this->builtAt = 0; // a worker that lives on uses them from its next request
    }

    private static function canFinishEarly(): bool
    {
        return function_exists('fastcgi_finish_request') || function_exists('litespeed_finish_request')
            || in_array(PHP_SAPI, ['cli', 'embed', 'phpdbg'], true); // a worker loop or a script: nobody is waiting
    }

    /** Give the visitor their whole page, and close the connection where PHP can. */
    private static function finishResponse(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close(); // or the visitor's next page would wait for this one's session
        }
        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();
        } elseif (function_exists('litespeed_finish_request')) {
            litespeed_finish_request();
        } elseif (!in_array(PHP_SAPI, ['cli', 'embed', 'phpdbg'], true)) {
            while (ob_get_level() > 0 && @ob_end_flush()) {
            }
            flush();
        }
    }

    /** A path the owner gave, whatever folder PHP is in when it is used: at the end of a request that can be another. */
    private static function absolute(string $path): string
    {
        return preg_match('~^([/\\\\]|[a-z]:|[a-z0-9.+-]+://)~i', $path) ? $path : getcwd() . DIRECTORY_SEPARATOR . $path;
    }

    /**
     * The built guard, or null when it could not be built (the middleware then passes requests through).
     *
     * @param string $path the page that is asked for. An address check may be the first request in a long time, so what
     *     Doxa knows of it is fetched before it is answered, if that was not done in the last minute.
     */
    public function guard(string $path = ''): ?Guard
    {
        if ($this->waitingSince === 0) {
            $this->waitingSince = time();
        }
        if (str_starts_with($path, CHECK_PATH)) {
            $this->catchUp(false);
        } elseif (time() - $this->waitingSince >= 60) {
            $this->waitingSince = time();
            $this->catchUp(false); // PHP that lives on, and nothing calls afterResponse()
        }
        if ($this->cloud !== null && $this->guard !== null && time() - $this->builtAt >= 30) {
            // PHP that lives on between requests: another process may have fetched new rules.
            $this->builtAt = time();
            try {
                $this->guard = ($this->rebuild)($this->cloudRules(PHP_INT_MAX));
            } catch (\Throwable $e) {
                $this->report('Kept the current rules: ' . $e->getMessage());
            }
        }
        return $this->guard;
    }

    /**
     * For the middleware: whether the business check wants to see this request, and seen() what it carried and what the
     * app answered. Only for one that was let through. Neither ever throws.
     */
    public function watches(string $method, string $path): bool
    {
        // Where the visitor would wait for it, only what can go with the next batch or with the next rules.
        return $this->exchanges !== null && $this->exchanges->watches($method, $path)
            && (self::canFinishEarly() || $this->exchanges->shares() || time() >= ($this->reporter->state()['rules'] ?? 0));
    }

    /** @param array $s as Doxa\Guard\exchange() reads it. It is only remembered until the visitor has their page. */
    public function seen(array $s): void
    {
        $this->exchanges?->seen($s);
    }

    /** The visitor's address, read from X-Forwarded-For the same way across every Doxa guard. */
    public function clientIp(?string $forwarded, ?string $remote): string
    {
        return client_address($forwarded, $remote, $this->trustProxy);
    }

    /** How many proxies in front of the app are trusted. */
    public function proxies(): int
    {
        return proxy_count($this->trustProxy);
    }

    /**
     * The client's TLS fingerprint, when the connection is from a proxy that may pass one on (`fingerprint`).
     *
     * @param string $peer who really connected
     * @param callable $header fn(string $name): mixed, the header as one text, or a list of every copy that was sent
     */
    public function fingerprint(string $peer, callable $header): ?string
    {
        return proxy_fingerprint($this->fingerprint, $peer, $header);
    }

    /** True when the path, as it was sent, is opted out of guarding by an entry of `allow`. */
    public function isAllowed(string $path): bool
    {
        return path_allowed($path, $this->allow);
    }

    /**
     * Optional context helper: true when the `authed` callable says this request is from a logged-in
     * user. Shield itself NEVER calls this to skip a check — attack rules apply to everyone, signed in
     * or not (an attacker can sign in with stolen credentials or just register). It is here only for an
     * app that wants the signal for its own logging. Never throws.
     */
    public function isAuthed(mixed $request): bool
    {
        if ($this->authed === null) {
            return false;
        }
        try {
            return (bool) ($this->authed)($request);
        } catch (\Throwable $e) {
            $this->report('Doxa Shield authed() threw: ' . $e->getMessage());
            return false;
        }
    }

    /** Pass a message to the onError callback, or to the server's error log when there is none. Never throws. */
    public function report(string $message): void
    {
        try {
            $this->onError === null ? say($message) : ($this->onError)($message);
        } catch (\Throwable) {
        }
    }

    /** A PSR-15 middleware with these defaults, for Slim, Mezzio or any PSR-15 app. */
    public function psr15(ResponseFactoryInterface $responses): ShieldMiddleware
    {
        return new ShieldMiddleware($this, $responses);
    }

    /** A Laravel middleware with these defaults. */
    public function laravel(): \Doxa\Laravel\DoxaShield
    {
        return new \Doxa\Laravel\DoxaShield($this);
    }

    /**
     * Plain PHP: call at the top of index.php. Refuses the request (and exits) when Shield says so in
     * enforce mode; otherwise records the response at the end. Reads PHP's superglobals. Fails open.
     * In a worker loop of your own use psr15(), since the exit would end the loop.
     */
    public function protect(): void
    {
        try {
            $this->finishRequest(false);
            [$path, $query, $sent] = request_target();
            $guard = $this->guard($path);
            if ($guard === null || $this->isAllowed($sent)) {
                return;
            }
            $method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
            $ua = isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : null;
            $ip = $this->clientIp((string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''), (string) ($_SERVER['REMOTE_ADDR'] ?? ''));
            $decision = judge_sent($guard, $ip, $method, $path, $query, $ua, $text, sent_fingerprint($this->fingerprint), sent_caller($this->trustProxy));
            $started = microtime(true); // of the app itself
            $record = static fn (?int $status) => $guard->record($ip, $method, $path, $status, (microtime(true) - $started) * 1000, $ua, $decision);
            if (!$decision->block) {
                $seen = !$this->watches($method, $path) ? null : [
                    'ip' => $ip, 'host' => (string) ($_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST'] ?? ''),
                    'method' => $method, 'path' => $path, 'query' => $query, 'userAgent' => $ua, 'body' => $text,
                    'authorization' => (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? ''),
                    'cookie' => (string) ($_SERVER['HTTP_COOKIE'] ?? ''), 'type' => (string) ($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? ''),
                ];
                $this->finish = $seen === null ? $record : function (?int $status) use ($record, $seen, $started): void {
                    $record($status);
                    $this->seen($seen + ($status === null ? [] : ['status' => $status, 'ms' => (microtime(true) - $started) * 1000, 'answer' => buffered_answer()]));
                };
                if (!$this->finishesAtEnd) {
                    $this->finishesAtEnd = true;
                    register_shutdown_function(fn () => $this->finishRequest(true));
                }
                return;
            }
            $record($decision->status);
        } catch (\Throwable $e) {
            $this->report('Doxa Shield passed a request through after an error: ' . $e->getMessage());
            return;
        }
        send_block($decision);
        exit;
    }

    /** Record the request that protect() let through, once. $answered: PHP still knows its status. */
    private function finishRequest(bool $answered): void
    {
        [$finish, $this->finish] = [$this->finish, null];
        $finish && $finish($answered ? final_status() : null);
    }
}
