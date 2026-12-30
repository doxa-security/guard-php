<?php

declare(strict_types=1);

namespace Doxa\Guard;

/**
 * Where counts, bans and fetched rules are kept between requests, shared by all of an app's PHP processes.
 *
 * Addresses are spread over a fixed number of boxes, each of a fixed size. So a flood can only ever write so much, and
 * making room costs a look at one box and not at everything: the address not seen for longest goes, and a banned one
 * only when all in the box are banned, the ban that ends soonest first.
 *
 * For a store of your own (Redis, say), extend this and write read() and change().
 */
abstract class Store
{
    private const BOXES = 256;
    private const PER_BOX = 200;

    /** What is in a box; an empty array when there is nothing. */
    abstract protected function read(string $box): array;

    /**
     * Call $change once with what is in the box and keep what it returns (null: change nothing). No other process may
     * read or change the box in between, or two requests at once would count as one.
     *
     * @param callable $change fn(array $entries): ?array
     */
    abstract protected function change(string $box, callable $change): void;

    public function get(string $group, string $id, float $now): ?array
    {
        $e = $this->read(self::box($group, $id))[$id] ?? null;
        return is_array($e) && $e[0] > $now ? $e[1] : null;
    }

    /**
     * Change one entry in one step, whatever other processes do at the same time.
     *
     * @param callable $change fn(?array $value): ?array, called once; null leaves the entry as it was
     */
    public function update(string $group, string $id, int $ttl, float $now, callable $change): void
    {
        $this->change(self::box($group, $id), static function (array $all) use ($id, $ttl, $now, $change): ?array {
            $e = $all[$id] ?? null;
            $value = $change(is_array($e) && $e[0] > $now ? $e[1] : null);
            if ($value === null) {
                return null;
            }
            unset($all[$id]); // put back last: the first is then the one not seen for longest
            $all = array_filter($all, static fn ($x): bool => is_array($x) && $x[0] > $now);
            $all[$id] = [$now + $ttl, $value];
            if (count($all) > self::PER_BOX) {
                $soonest = INF;
                foreach ($all as $k => [, $v]) {
                    $until = $v['banUntil'] ?? 0;
                    if ($until < $soonest) {
                        [$soonest, $victim] = [$until, $k];
                    }
                    if ($until <= $now) {
                        $victim = $k;
                        break;
                    }
                }
                unset($all[$victim]);
            }
            return $all;
        });
    }

    /** @return \Generator<string, array> every entry of a group that has not ended, by id; one box in memory at a time */
    public function all(string $group, float $now): \Generator
    {
        for ($i = 0; $i < self::BOXES; $i++) {
            foreach ($this->read(sprintf('%s-%02x', $group, $i)) as $id => $e) {
                if (is_array($e) && $e[0] > $now) {
                    yield $id => $e[1];
                }
            }
        }
    }

    private static function box(string $group, string $id): string
    {
        return $group . '-' . substr(hash('sha256', $id), 0, 2);
    }
}

/** For tests, or one long-running process that shares with no other. */
final class ArrayStore extends Store
{
    private array $boxes = [];

    protected function read(string $box): array
    {
        return $this->boxes[$box] ?? [];
    }

    protected function change(string $box, callable $change): void
    {
        $this->boxes[$box] = $change($this->boxes[$box] ?? []) ?? $this->boxes[$box] ?? [];
    }
}

final class ApcuStore extends Store
{
    protected function read(string $box): array
    {
        $v = apcu_fetch('doxa:' . $box);
        return is_array($v) ? $v : [];
    }

    protected function change(string $box, callable $change): void
    {
        $lock = "doxa:$box:lock";
        $ms = static fn (): int => (int) (microtime(true) * 1000);
        $mine = $began = $ms();
        while (!apcu_add($lock, $mine)) {
            $held = apcu_fetch($lock);
            // Whoever holds it for a second was stopped in the middle. Only one of those waiting can take it over.
            if (is_int($held) && $mine - $held > 1000 && apcu_cas($lock, $held, $mine)) {
                break;
            }
            if ($mine - $began > 3000) {
                break; // never keep a visitor waiting for a count
            }
            usleep(random_int(50, 500));
            $mine = $ms();
        }
        try {
            $new = $change($this->read($box));
            if ($new !== null) {
                apcu_store('doxa:' . $box, $new, 8 * 86400);
            }
        } finally {
            if (apcu_fetch($lock) === $mine) {
                apcu_delete($lock);
            }
        }
    }
}

final class FileStore extends Store
{
    private ?string $dir;

    /** @param string|null $dir a folder of its own, used as given; left out, Shield's own in the system's temp folder */
    public function __construct(?string $dir = null)
    {
        $this->dir = $dir ?? private_dir();
        if ($this->dir !== null && !is_dir($this->dir)) {
            @mkdir($this->dir, 0700, true);
        }
    }

    protected function read(string $box): array
    {
        return $this->dir === null ? [] : read_file("$this->dir/$box.json");
    }

    protected function change(string $box, callable $change): void
    {
        if ($this->dir === null) {
            $change([]);
            return;
        }
        change_file("$this->dir/$box.json", $change);
        sweep($this->dir);
    }
}

function default_store(): Store
{
    if (function_exists('apcu_enabled') && apcu_enabled()) {
        return new ApcuStore();
    }
    return private_dir() === null ? new ArrayStore() : new FileStore();
}

/** Bytes that are not UTF-8 become U+FFFD here, where json_encode alone would give up on the whole value. */
function to_json(mixed $value): string
{
    return (string) json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
}

/** @return resource|null an open file that only this user can read */
function open_private(string $path, string $mode)
{
    $new = !file_exists($path);
    $f = @fopen($path, $mode);
    if ($f !== false && $new) {
        @chmod($path, 0600); // a file the owner made keeps the rights it was given
    }
    return $f ?: null;
}

/** Whether $path still is the file that $f has open: another process may have moved or removed it. */
function same_file($f, string $path): bool
{
    clearstatcache(true, $path);
    return (fstat($f)['ino'] ?? null) === (@stat($path)['ino'] ?? false);
}

/** What change_file() wrote. Never half of it. */
function read_file(string $path): array
{
    $f = @fopen($path, 'rb');
    if ($f === false) {
        return [];
    }
    flock($f, LOCK_SH);
    $v = json_decode((string) stream_get_contents($f), true);
    fclose($f);
    return is_array($v) ? $v : [];
}

/**
 * Read a small file, change it and write it back with no other process in between.
 *
 * @param callable $change fn(array $value): ?array, called once, also when the file can't be opened; null writes nothing
 * @return bool whether it was kept
 */
function change_file(string $path, callable $change): bool
{
    $f = null;
    for ($i = 0; $i < 10; $i++) {
        $f = open_private($path, 'c+b');
        if ($f === null) {
            break;
        }
        flock($f, LOCK_EX);
        if (same_file($f, $path)) {
            break;
        }
        fclose($f); // removed while we waited for it
        $f = null;
    }
    if ($f === null) {
        $change([]);
        return false;
    }
    try {
        $v = json_decode((string) stream_get_contents($f), true);
        $v = $change(is_array($v) ? $v : []);
        if ($v === null) {
            return true;
        }
        $json = to_json($v);
        rewind($f);
        $ok = @fwrite($f, $json) === strlen($json);
        ftruncate($f, $ok ? strlen($json) : 0);
        return $ok;
    } finally {
        fclose($f);
    }
}

/**
 * Append each event as a line of JSON to a file that only this user can read, making its folder when needed. Past
 * $maxBytes it is renamed to <path>.1, so there are never more than two. A full or missing disk is passed over.
 */
function file_sink(string $path, int $maxBytes = 10 * 1024 * 1024): callable
{
    return static function (array $item) use ($path, $maxBytes): void {
        $f = open_private($path, 'ab');
        if ($f === null) {
            @mkdir(dirname($path), 0700, true);
            $f = open_private($path, 'ab');
        }
        if ($f === null) {
            return;
        }
        // Lines are added in one write each, so they need no lock. Only one process may rename.
        @fwrite($f, to_json($item) . "\n");
        if ((fstat($f)['size'] ?? 0) > $maxBytes && flock($f, LOCK_EX | LOCK_NB) && same_file($f, $path)) {
            @rename($path, "$path.1");
        }
        fclose($f);
    };
}

/** The folders the web server hands out files from, as far as PHP can tell. The app's own comes first. */
function public_folders(): array
{
    $real = static fn (string $dir): string|false => $dir === '' ? false : realpath($dir);
    $root = $real((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''));
    $script = in_array(PHP_SAPI, ['cli', 'phpdbg', 'embed'], true) ? false : $real(dirname((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')));
    if ($root !== false && $script !== false && !is_inside($script, [$root])) {
        return [$script, $root]; // an alias, or many sites with one document root
    }
    return array_values(array_filter([$root, $script], 'is_string'));
}

/** @param list<string> $folders */
function is_inside(string $path, array $folders): bool
{
    // What does not exist yet is judged by the nearest folder above it that does.
    while (($real = realpath($path)) === false && dirname($path) !== $path) {
        $path = dirname($path);
    }
    foreach ($folders as $f) {
        if ($real === $f || str_starts_with((string) $real, rtrim($f, '/\\') . DIRECTORY_SEPARATOR)) {
            return true;
        }
    }
    return false;
}

/** Tells apart the apps that share a server or a store: by the app key, never readable from this, else by folder. */
function app_id(?string $key = null): string
{
    $folder = static fn (): string => public_folders()[0] ?? (realpath(dirname((string) ($_SERVER['SCRIPT_FILENAME'] ?? '.'))) ?: (string) getcwd());
    return substr(hash('sha256', $key !== null && $key !== '' ? "doxa key $key" : 'doxa folder ' . $folder()), 0, 16);
}

/**
 * Shield's own folder in the system's temp folder, which only this user can open. Null when there can't be one, or when
 * it would be public, or when somebody else made it first.
 */
function private_dir(): ?string
{
    $uid = function_exists('posix_geteuid') ? posix_geteuid() : null;
    $dir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'doxa-guard' . ($uid === null ? '' : "-$uid");
    if (is_inside($dir, public_folders())) {
        return null;
    }
    if (!is_dir($dir)) {
        @mkdir($dir, 0700);
    }
    clearstatcache(true, $dir);
    if (!@is_dir($dir) || is_link($dir) || !is_writable($dir) || ($uid !== null && fileowner($dir) !== $uid)) {
        return null;
    }
    if (DIRECTORY_SEPARATOR === '/' && (fileperms($dir) & 0077) !== 0 && !@chmod($dir, 0700)) {
        return null;
    }
    return $dir;
}

/**
 * The file for events when the owner names none: .doxa/ in the project above the public folder, when that clearly is
 * one, else Shield's own folder. It holds visitors' addresses, so never in a public folder: null when nothing else is left.
 */
function default_log(string $app): ?string
{
    $public = public_folders();
    if ($public) {
        $root = dirname($public[0]);
        $dir = $root . DIRECTORY_SEPARATOR . '.doxa';
        if ($root !== $public[0] && is_file("$root/composer.json") && is_writable(is_dir($dir) ? $dir : $root) && !is_inside($dir, $public)) {
            return $dir . DIRECTORY_SEPARATOR . 'shield-events.jsonl';
        }
    }
    $own = private_dir();
    return $own === null ? null : "$own/events-$app.jsonl";
}

/** Once a day, remove Shield's own files that nothing has written to for eight days: apps that are gone, and old visitors. */
function sweep(string $dir): void
{
    $mark = "$dir/swept";
    clearstatcache(true, $mark);
    if ((int) @filemtime($mark) > time() - 86400 || !@touch($mark)) {
        return;
    }
    @chmod($mark, 0600);
    $old = static fn (string $f): bool => (int) @filemtime($f) < time() - 8 * 86400;
    foreach (@scandir($dir) ?: [] as $name) {
        $path = "$dir/$name";
        if (preg_match('/^((rl|bh|ac|rules)-[0-9a-f]{16}-[0-9a-f]{2}\.json|said-[0-9a-f]{16})$/D', $name) && $old($path)) {
            @unlink($path);
        } elseif (preg_match('/^spool-[0-9a-f]{16}$/D', $name) && $old($path) && $old("$path/queue") && $old("$path/state") && $old("$path/lock")) {
            array_map(static fn (string $f) => @unlink("$path/$f"), ['queue', 'state', 'lock']);
            @rmdir($path);
        }
    }
}

/** The server's error log, at most once a minute for the same message. */
function say(string $message): void
{
    $message = str_starts_with($message, 'Doxa Shield') ? $message : "Doxa Shield: $message";
    if (is_time($message)) {
        error_log($message);
    }
}

/** Whether a minute has passed since this was last asked for the same thing, by any process: PHP starts afresh for every request. */
function is_time(string $what): bool
{
    $dir = private_dir();
    if ($dir !== null) {
        $mark = "$dir/said-" . substr(hash('sha256', $what), 0, 16);
        clearstatcache(true, $mark);
        if ((int) @filemtime($mark) > time() - 60) {
            return false;
        }
        @touch($mark) && @chmod($mark, 0600);
    }
    return true;
}
