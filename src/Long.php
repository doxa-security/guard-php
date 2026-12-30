<?php

declare(strict_types=1);

namespace Doxa\Guard;

/*
 * Requests of any length. The first MAX_READ of one is judged first (Body.php), which is all there is to nearly every
 * request. What comes after it is looked through a stretch at a time: before the app runs where the server has all of it
 * already, and else before the app gets each stretch (ReplayStream). So an attack at the far end of a large request never
 * arrives whole, and a large request is never held in memory. Past the app's own limit (size in the rules), a request is
 * refused or let go. The same as src/guard/long.ts of the main guard.
 */

/** How much is looked through at a time, and how much of the text before it is looked at again: an attack may lie across two. */
const STEP = 65_536;
const OVERLAP = 4_096;
/** What fits in this was looked through whole before. */
const SHORT = 65_536;
/** How long a part's headers may be. */
const MAX_HEAD = 16_384;

/** What follows a long request: asked as it goes by, before the app gets each stretch. Answers when something is caught. */
final class Follow
{
    private bool $over = false;
    private bool $found = false;

    public function __construct(private Guard $guard, private string $ip, private string $method, private string $path)
    {
    }

    /** That this many bytes were sent so far. */
    public function size(int $bytes): ?Decision
    {
        $d = $this->over ? null : $this->guard->judgeSize($bytes, $this->ip, $this->method, $this->path);
        $this->over = $this->over || $d !== null;
        return $d;
    }

    /** A stretch of the text in it. One event for each request. */
    public function text(string $text): ?Decision
    {
        $d = $this->found ? null : $this->guard->judgeText($text, $this->ip, $this->method, $this->path);
        $this->found = $this->found || $d !== null;
        return $d;
    }
}

/** Joins stretches of text for the patterns. The x keeps a pattern from taking the cut for the start or the end. */
final class Joined
{
    private string $before = '';
    private bool $any = false;

    public function __construct(private Follow $follow)
    {
    }

    public function add(string $text): ?Decision
    {
        // Text may be longer than what it was made of, and no more than MAX_TEXT of it is looked at at once.
        foreach ($text === '' ? [] : str_split($text, STEP) as $part) {
            $d = $this->follow->text(($this->any ? "x$this->before" : '') . $part . 'x');
            $this->before = self::last($this->before . $part);
            $this->any = true;
            if ($d !== null) {
                return $d;
            }
        }
        return null;
    }

    public function end(): ?Decision
    {
        return $this->any ? $this->follow->text("x$this->before") : null;
    }

    /** The last OVERLAP characters, or a little more: one can be 4 bytes long. */
    private static function last(string $text): string
    {
        $end = substr($text, -OVERLAP);
        return preg_match('~[\x80-\xFF]~', $end) ? substr($text, -4 * OVERLAP) : $end;
    }
}

/** The text of an upload that comes in stretches, without what is inside its files. The rules are those of multipart_text(). */
final class Upload
{
    private string $mark;
    private string $text = '';
    private int $part = 0;
    private bool $begins = true;
    private bool $afterLine = true;
    private bool $regular = true;
    private bool $file = false;
    private bool $doubt = false;
    private string $coded = '';
    private string $codedBefore = '';
    /** What was undone of coded fields in the last stretch. Apart from the rest, which may go on in the next one. */
    public string $undone = '';

    public function __construct(string $boundary)
    {
        $this->mark = "--$boundary";
    }

    public function add(string $stretch, bool $last): string
    {
        $this->text .= $stretch;
        $this->undone = '';
        $out = '';
        $from = 0; // of what is left of the text
        $line = -1; // where the next empty line is; found once, so that many small parts cost no more than one
        while (true) {
            $at = strpos($this->text, $this->mark, $from);
            if ($this->begins) {
                if ($line < $from) {
                    $line = strpos($this->text, "\r\n\r\n", $from);
                    $line = $line === false ? PHP_INT_MAX : $line;
                }
                $end = $line < ($at === false ? strlen($this->text) : $at - 3) ? $line - $from : false;
                if ($end === false && $at === false && !$last && strlen($this->text) - $from < MAX_HEAD) {
                    break; // the headers aren't all here yet
                }
                $out .= $this->begin(substr($this->text, $from, min(MAX_HEAD + ($end === false ? 0 : $end + 4), ($at === false ? strlen($this->text) : $at) - $from)), $end);
            }
            // Where nothing says that the part ends, the mark may have begun, after a line end.
            $to = $at !== false ? $at : ($last ? strlen($this->text) : max($from, strlen($this->text) - strlen($this->mark) - 2));
            if (!$this->file) {
                $out .= $this->shown(substr($this->text, $from, $to - $from), $at !== false || $last);
            }
            if ($at === false) {
                $from = $to;
                break;
            }
            if ($to > $from) {
                $this->afterLine = $to - $from > 1 && substr($this->text, $to - 2, 2) === "\r\n";
            }
            $from = $to + strlen($this->mark);
            $this->part++;
            $this->begins = true;
        }
        $this->text = substr($this->text, $from);
        return $out;
    }

    /** What kind of part this is, going by its start. $end: of its headers, when they end. */
    private function begin(string $part, int|false $end): string
    {
        $line = strpos($part, "\r\n");
        $head = $end === false || $line === false ? '' : substr($part, $line + 2, max(0, $end - $line - 2));
        $this->regular = $this->regular && ($this->part === 0
            ? $part === '' || $part === "\r\n"
            : $this->afterLine && str_starts_with($part, "\r\n") && preg_match(PART_HEADERS, $head) === 1);
        $named = stripos($head, 'content-disposition') !== false;
        $this->file = $this->part > 0 && $this->regular && $named && is_file_part($head);
        $this->doubt = $named ? stripos($head, 'filename') !== false && !is_text(substr($part, $end + 4)) : !is_text($part);
        $this->coded = preg_match('~content-transfer-encoding\s*:\s*(base64|quoted-printable)~i', substr($part, 0, MAX_HEAD), $m) ? strtolower($m[1]) : '';
        $this->codedBefore = '';
        $this->begins = false;
        return $this->file ? "$head\n" : '';
    }

    private function shown(string $piece, bool $ends): string
    {
        // A field ends as in any form: one that ends in a quote, before the -- of the mark, would look like SQL.
        $field = $ends ? (str_ends_with($piece, "\r\n") ? substr($piece, 0, -2) : $piece) . "&\n" : $piece;
        if ($this->coded !== '') {
            $all = $this->codedBefore . $piece;
            $this->codedBefore = substr($piece, -OVERLAP);
            if ($this->coded === 'base64') {
                $letters = (string) preg_replace('~[^A-Za-z0-9+/]~', '', $all);
                for ($i = 0; $i < 4; $i++) { // where a group of four begins isn't known here
                    $this->undone .= "&\n" . base64_decode(substr($letters, $i)) . "&\n";
                }
            } else {
                $this->undone .= "&\n" . unquoted($all) . "&\n";
            }
        }
        return $this->doubt ? in_doubt($field) : $field;
    }
}

/** Looks through what is sent a stretch at a time, going by its type and its start as body_text() does. */
final class Stretches
{
    private Joined $joined;
    private Joined $undone;
    /** @var callable|false|null how to read the text in it: fn(string $bytes, bool $last): array{0: string, 1?: string}, with what was undone of it; false when it holds none */
    private $read = null;

    public function __construct(private string $type, Follow $follow)
    {
        $this->joined = new Joined($follow);
        $this->undone = new Joined($follow);
    }

    private function next(string $bytes, bool $last): ?Decision
    {
        $text = ($this->read)($bytes, $last);
        return $this->joined->add($text[0]) ?? $this->undone->add($text[1] ?? '');
    }

    /** Nothing in it is text, such as a video. */
    public function idle(): bool
    {
        return $this->read === false;
    }

    public function add(string $bytes): ?Decision
    {
        if ($bytes === '') {
            return null;
        }
        $this->read ??= self::reader($this->type, $bytes);
        foreach ($this->read === false ? [] : str_split($bytes, STEP) as $part) {
            $d = $this->next($part, false);
            if ($d !== null) {
                return $d;
            }
        }
        return null;
    }

    public function end(): ?Decision
    {
        return $this->read ? $this->next('', true) ?? $this->joined->end() : null;
    }

    private static function reader(string $type, string $first): callable|false
    {
        if (preg_match('~^\s*multipart/~i', $type)) {
            $boundary = clear_boundary($type);
            if ($boundary !== null) {
                $upload = new Upload($boundary);
                return static fn (string $bytes, bool $last): array => [$upload->add($bytes, $last), $upload->undone];
            }
            return static fn (string $bytes): array => [(string) preg_replace('~[\r\n][ \t]{0,16}--~', "&\n--", is_text($bytes) ? $bytes : in_doubt($bytes))]; // a field ends as in any form
        }
        // The attacks themselves are plain characters, which in wide text have zeros between them.
        if (in_array(substr($first, 0, 2), ["\xFF\xFE", "\xFE\xFF"], true) || preg_match('~charset\s*=\s*"?utf-?(16|32)~i', $type)) {
            return static fn (string $bytes): array => [str_replace("\0", '', $bytes)];
        }
        return body_text(substr($first, 0, 512), $type) === '' ? false : static fn (string $bytes): array => [$bytes];
    }
}

/** A compressed request is judged both ways, as in text_of(): the readable stretches of it as it came, and unpacked. */
final class Packed
{
    private Joined $came;
    private Stretches $inside;
    private ?\InflateContext $zlib = null;
    private string $unpacked = '';
    private int $n = 0;

    public function __construct(string $type, string $kind, private Follow $follow, private int $limit)
    {
        $this->came = new Joined($follow);
        $this->inside = new Stretches($type, $follow);
        $this->zlib = unpacker($kind);
    }

    public function idle(): bool
    {
        return false;
    }

    public function add(string $bytes): ?Decision
    {
        return $this->unpack($bytes) ?? $this->came->add(readable($bytes));
    }

    public function end(): ?Decision
    {
        return $this->inside->add($this->unpacked) ?? $this->inside->end() ?? $this->came->end();
    }

    private function unpack(string $bytes): ?Decision
    {
        foreach ($this->zlib === null || $bytes === '' ? [] : str_split($bytes, 1_024) as $part) { // small, since each byte can become a thousand
            [$more, $goesOn] = unpack_part($this->zlib, $part);
            if (!$goesOn) {
                $this->zlib = null;
            }
            $this->n += strlen($more);
            // A few bytes can unpack to more than the app could ever hold, so what is inside counts as well.
            $over = $this->follow->size($this->n);
            if ($over?->block) {
                return $over;
            }
            $this->unpacked .= $more;
            if (strlen($this->unpacked) >= STEP) {
                [$more, $this->unpacked] = [$this->unpacked, ''];
                $d = $this->inside->add($more);
                if ($d !== null) {
                    return $d;
                }
            }
            if ($this->zlib === null || $this->n > $this->limit) {
                $this->zlib = null;
                break;
            }
        }
        return null;
    }
}

/** What a request carries: its start, and how to read on; or what PHP or the app made of it already. */
final class Sent
{
    /**
     * @param mixed $fields what was made of it, when it can't be read any more
     * @param int $size how much was sent, when that is known from something else than its length header
     * @param \Closure|null $rest fn(callable $each): void, gives $each what comes after $bytes in stretches until it
     *   returns false, and puts everything back
     * @param ReplayStream|null $once the stream that the app gets, when what comes after $bytes can be read only once
     */
    public function __construct(
        public string $type = '',
        public string $encoding = '',
        public string $bytes = '',
        public mixed $fields = null,
        public int $size = 0,
        public ?\Closure $rest = null,
        public ?ReplayStream $once = null,
    ) {
        $kind = strtolower(trim($encoding));
        $this->encoding = $kind === 'identity' ? '' : $kind;
    }

    /** The text of its start. */
    public function text(): string
    {
        return $this->fields !== null ? fields_text($this->fields) : text_of($this->bytes, $this->type, $this->encoding);
    }
}

/**
 * Judge a request, whatever its length. One that says it is too large is refused before any of it is read.
 *
 * @param int $length what its length header says, or 0
 * @param callable $check fn(string $body): Decision, asks the guard with what is known before anything is read
 * @param callable $read fn(): Sent
 */
function judge(Guard $guard, Follow $follow, int $length, callable $check, callable $read): Decision
{
    [$max, $refuse] = [$guard->limit['bytes'], $guard->limit['refuse']];
    if ($refuse && $length > $max) {
        $d = $check('');
        return $d->block ? $d : $follow->size($length) ?? $d;
    }
    $sent = $read();
    try {
        $text = $sent->text();
    } catch (\Throwable) {
        $text = ''; // it can't be read here: the app will find the same
    }
    $d = $check($text);
    if ($d->block) {
        return $d;
    }
    try {
        $found = look_on($sent, strlen($text), $follow, $max, $length, $d->event !== null, $d->allowed !== null);
        return $found?->block ? $found : $d;
    } catch (\Throwable) {
        return $d; // what was looked at is judged
    }
}

/**
 * Looks through all of it, or sees to it that this is done before the app reads it. $caught: there is an event already, and
 * one is enough. $trusted: an allow rule of the owner's let it through, so only how much it is counts.
 */
function look_on(Sent $sent, int $shown, Follow $follow, int $max, int $length, bool $caught, bool $trusted): ?Decision
{
    $n = strlen($sent->bytes);
    $over = $follow->size(max($length, $sent->size, $n));
    if ($over?->block || $caught) {
        return $over;
    }
    if ($trusted) {
        $sent->once?->follow($follow, null, $n, $max);
        if ($sent->rest !== null && $length === 0) { // else its length is known, and was judged
            ($sent->rest)(static function (string $part) use ($follow, $max, &$n, &$over): bool {
                $n += strlen($part);
                $over = $follow->size($n) ?? $over;
                more_time();
                return !$over?->block && $n <= $max;
            });
        }
        return $over;
    }
    if ($sent->fields !== null) {
        return $shown <= SHORT ? null : look_at_fields($sent->fields, new Joined($follow), $max);
    }
    if ($sent->rest === null && $sent->once === null && strlen($sent->bytes) <= SHORT && $sent->encoding === '') {
        return null;
    }
    $look = $sent->encoding === '' ? new Stretches($sent->type, $follow) : new Packed($sent->type, $sent->encoding, $follow, $max);
    $d = null;
    for ($at = 0, $end = min(strlen($sent->bytes), $max); !$d && $at < $end; $at += STEP) {
        $d = $look->add(substr($sent->bytes, $at, min(STEP, $end - $at)));
        more_time();
    }
    if ($d?->block) {
        return $d;
    }
    if ($sent->once !== null) {
        $sent->once->follow($follow, $d ? null : $look, $n, $max);
        return null;
    }
    if ($sent->rest !== null) {
        ($sent->rest)(static function (string $part) use ($follow, $look, $length, $max, &$n, &$d): bool {
            $before = $n;
            $n += strlen($part);
            $over = $follow->size($n);
            $d = $over?->block ? $over : $d ?? $look->add(substr($part, 0, $max - $before));
            more_time();
            // Without a length, the rest is still counted.
            return !$d?->block && $n <= $max && (($d === null && !$look->idle()) || $length === 0);
        });
    }
    return $d ?? $look->end();
}

/** What was parsed already, all of it: a name or a value may be as long as PHP takes. */
function look_at_fields(mixed $fields, Joined $joined, int $max): ?Decision
{
    $text = '';
    $n = 0;
    foreach (fields_pieces($fields) as $piece) {
        $text .= $piece;
        if (strlen($text) >= STEP) {
            $d = $joined->add($text);
            if ($d !== null || ($n += strlen($text)) > $max) {
                return $d;
            }
            $text = '';
            more_time();
        }
    }
    return $joined->add($text) ?? $joined->end();
}

/** Fields that something has parsed already, as fields_text() writes them, in pieces so that they are never in memory twice. */
function fields_pieces(mixed $fields, int $deep = 0): \Generator
{
    if ($fields instanceof \stdClass) {
        $fields = (array) $fields;
    }
    if (is_string($fields)) {
        yield '"';
        for ($at = 0; $at < strlen($fields); $at += STEP) {
            yield substr(to_json(substr($fields, $at, STEP)), 1, -1);
        }
        yield '"';
    } elseif (!is_array($fields) || $deep > 64) {
        yield is_scalar($fields) ? to_json($fields) : 'null';
    } else {
        $list = array_is_list($fields);
        yield $list ? '[' : '{';
        $first = true;
        foreach ($fields as $name => $value) {
            yield $first ? '' : ',';
            $first = false;
            if (!$list) {
                yield from fields_pieces((string) $name);
                yield ':';
            }
            yield from fields_pieces($value, $deep + 1);
        }
        yield $list ? ']' : '}';
    }
}

/** Starts PHP's clock for this script afresh, so that looking through a large request takes nothing from the app's own time. */
function more_time(): void
{
    $limit = (int) ini_get('max_execution_time');
    if ($limit > 0 && function_exists('set_time_limit')) {
        @set_time_limit($limit);
    }
}

/** How much was uploaded, by what PHP says of the files. */
function files_size(array $files): int
{
    $size = 0;
    foreach ($files as $f) {
        $all = is_array($f) ? (array) ($f['size'] ?? 0) : [];
        array_walk_recursive($all, static function (mixed $n) use (&$size): void {
            $size += (int) $n;
        });
    }
    return $size;
}
