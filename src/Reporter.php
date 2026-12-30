<?php

declare(strict_types=1);

namespace Doxa\Guard;

/**
 * Keeps what the guard caught in a small file until it can be handed on: to the app's own sink, and with an app
 * key to Doxa Cloud. PHP has no background thread, so a request only ever adds a line here; run() does the rest,
 * and is called once the visitor already has their page (see Doxa\Shield::afterResponse()).
 *
 * What a banned address is refused is summed on the way out: one event each would flood the reporter in the middle
 * of an attack, and none at all would hide most of what Shield did. What the owner's own rules did is summed as well, and
 * what they let through apart, so that neither crowds out the other. What cannot be sent is dropped, with a warning at
 * most once a minute that never holds the key. Of a request, events carry no cookies, and of its query string and body only the short piece that
 * gives an attack away, with secrets hidden.
 */
final class Reporter
{
    /** Seconds between two sends, and after one that failed. */
    private const SEND_EVERY = 15;
    private const RETRY_AFTER = 60;
    private const WARN_EVERY = 60;
    private const PER_REQUEST = 500;
    /**
     * Sums at once: of a banned address (or client there) one for each page, and past this many without the page, so that the
     * total stays right. Of anything else only the first page is kept: a rule of the owner's has no end, and one visitor who
     * asks for endless pages must not use up the space there is for reports.
     */
    private const MAX_TALLY = 500;
    private const MAX_BYTES = 10_000_000;

    /** @var callable fn(string $message): void */
    private $warn;
    /** @var callable fn(): float */
    private $clock;

    /**
     * @param string $dir a folder of this app's own, shared by all of its PHP processes
     * @param callable|null $local fn(array $event): void, gets the sums too (single events reach it directly)
     */
    public function __construct(
        public readonly string $dir,
        private ?string $key = null,
        private string $url = '',
        private mixed $local = null,
        ?callable $warn = null,
        private float $timeout = 3.0,
        ?callable $clock = null,
    ) {
        $this->warn = $warn ?? static function (string $m): void { error_log($m); };
        $this->clock = $clock ?? static fn (): float => microtime(true);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
    }

    /** Add one event. sum: there can be thousands of it, such as refusals of an already banned address. */
    public function add(array $event, bool $sum = false): void
    {
        if (!$sum && $this->key === null) {
            return; // the local sink already has it
        }
        $f = open_private($this->dir . '/queue', 'ab');
        if ($f === null) {
            return;
        }
        if (flock($f, LOCK_EX) && (fstat($f)['size'] ?? 0) < self::MAX_BYTES) {
            @fwrite($f, ($sum ? 'b' : 'e') . to_json($event) . "\n");
        }
        fclose($f);
    }

    /** Whether there is something to send, and it is time to. */
    public function due(): bool
    {
        clearstatcache(false, $this->dir . '/queue');
        return (int) @filesize($this->dir . '/queue') > 0 && ($this->clock)() >= ($this->state()['next'] ?? 0);
    }

    /** Hand on what is waiting, unless another process is doing so. */
    public function run(): void
    {
        $lock = open_private($this->dir . '/lock', 'c');
        if ($lock === null || !flock($lock, LOCK_EX | LOCK_NB)) {
            return;
        }
        try {
            [$events, $sums, $full] = $this->take();
            foreach ($sums as $e) {
                try {
                    $this->local && ($this->local)($e);
                } catch (\Throwable) {
                    // A broken sink must never break the app.
                }
            }
            $this->remember(['next' => ($this->clock)() + self::SEND_EVERY]);
            if ($this->key !== null) {
                $this->send(array_merge($events, array_map('Doxa\Guard\to_json', $sums)));
            }
            if ($full) {
                $this->warn('more was caught than could be kept, so some was not counted');
            }
            $own = private_dir();
            $own === null || sweep($own);
        } finally {
            fclose($lock);
        }
    }

    /** @return array{0: list<string>, 1: list<array>, 2: bool} the events as JSON, the sums, and whether the file was full */
    private function take(): array
    {
        $f = open_private($this->dir . '/queue', 'c+b');
        if ($f === null || !flock($f, LOCK_EX)) {
            return [[], [], false];
        }
        $full = (fstat($f)['size'] ?? 0) >= self::MAX_BYTES;
        $events = [];
        $sums = [[], []]; // refusals, and what was let through
        while (($line = fgets($f)) !== false) {
            if ($line[0] === 'e') {
                $events[] = rtrim(substr($line, 1)); // sent on as it is, since there can be very many
                continue;
            }
            $e = json_decode(substr($line, 1), true);
            if (!is_array($e)) {
                continue;
            }
            $detail = $e['detail'] ?? '';
            $passed = (int) in_array($e['action'], ['allowed', 'unsure'], true);
            // Of what an address on a list or an owner's rule refuses, only the first page is kept: such a rule has no end, and one
            // visitor who asks for endless pages must not use up the space there is for reports.
            $listed = $passed || $detail === '' || $detail === 'unsure_address';
            $who = "{$e['action']}|{$e['ruleId']}|{$e['ip']}|" . ($e['fingerprint'] ?? '') . '|' . ($listed ? $detail : '') . '|';
            $id = $listed ? $who : $who . $e['path'];
            if (!$listed && !isset($sums[$passed][$id]) && count($sums[$passed]) >= self::MAX_TALLY) {
                $e['path'] = ''; // so a scan of endless pages still counts in full
                $id = $who;
            }
            if (isset($sums[$passed][$id])) {
                $sums[$passed][$id]['count']++;
            } elseif (count($sums[$passed]) < self::MAX_TALLY * 2) {
                $sums[$passed][$id] = $e + ['count' => 1];
            }
        }
        ftruncate($f, 0);
        fclose($f);
        return [$events, [...array_values($sums[0]), ...array_values($sums[1])], $full];
    }

    /** @param list<string> $events as JSON */
    private function send(array $events): void
    {
        while ($events) {
            $body = '{"events":[' . implode(',', array_slice($events, 0, self::PER_REQUEST)) . ']}';
            [$status] = RemoteRules::http('POST', $this->url, ['Content-Type: application/json', 'Authorization: Bearer ' . $this->key], $body, $this->timeout);
            if ($status < 200 || $status > 299) {
                $this->remember(['next' => ($this->clock)() + self::RETRY_AFTER]);
                $why = match ($status) {
                    0 => 'it could not be reached',
                    401, 403 => 'it did not accept the key, check DOXA_KEY',
                    429 => 'the limit for today or this minute is used up',
                    default => "it answered $status",
                };
                $this->warn(count($events) . " events could not be sent to Doxa ($why) and were dropped; the app is still protected");
                return;
            }
            $events = array_slice($events, self::PER_REQUEST);
        }
    }

    /** Say something at most once a minute, over all of the app's processes. */
    public function warn(string $message): void
    {
        if (!$this->claim('warned', self::WARN_EVERY)) {
            return;
        }
        try {
            ($this->warn)('Doxa Shield: ' . $message);
        } catch (\Throwable) {
        }
    }

    /** What the app's processes share: when to send next, when to ask for rules, and when it may warn again. */
    public function state(): array
    {
        return read_file($this->dir . '/state');
    }

    public function remember(array $more): void
    {
        change_file($this->dir . '/state', static fn (array $have): array => $more + $have);
    }

    /** Whether it is time for $what, for one process only: the next time is $seconds from now. */
    public function claim(string $what, int $seconds): bool
    {
        $now = ($this->clock)();
        $mine = false;
        $kept = change_file($this->dir . '/state', static function (array $have) use ($what, $seconds, $now, &$mine): ?array {
            $mine = $now >= ($have[$what] ?? 0);
            return $mine ? [$what => $now + $seconds] + $have : null;
        });
        return $mine && $kept;
    }
}
