<?php

declare(strict_types=1);

namespace Doxa\Guard;

use Psr\Http\Message\StreamInterface;

/**
 * A stream that can be read only once, after the guard has read its start: it gives that start again and then the rest,
 * so the app reads every byte as it was sent. See psr_sent(). Where that rest is to be looked through, the app gets each
 * stretch of it only when nothing was found in it. Else reading fails, as if the visitor had left, and the middleware
 * answers with the refusal. The parameters have no types so that it fits every version of the interface.
 */
final class ReplayStream implements StreamInterface
{
    /** How much was read, and how much of that from the start. */
    private int $at = 0;
    private int $used = 0;
    /** What looks through the rest, until its end or until something is caught, and how much was sent by now. */
    private ?Follow $follow = null;
    private Stretches|Packed|null $look = null;
    private int $n = 0;
    private int $max = 0;
    /** Why the app gets no more. */
    public ?Decision $refused = null;

    /** @param bool $atOnce pass on every bit as it comes: a conversation waits for it */
    public function __construct(private string $start, private ?StreamInterface $rest, private bool $atOnce = false)
    {
    }

    /** Look through the rest before the app gets it. $n: how much came before, $max: up to where to look. */
    public function follow(Follow $follow, Stretches|Packed|null $look, int $n, int $max): void
    {
        [$this->follow, $this->look, $this->n, $this->max] = [$follow, $look, $n, $max];
    }

    /** The next stretch, looked through, becomes the start. */
    private function next(): void
    {
        $part = '';
        $wait = !$this->atOnce && $this->look !== null && !$this->look->idle();
        do {
            $more = $this->rest->eof() ? '' : $this->rest->read(STEP - strlen($part));
            $part .= $more;
        } while ($wait && $more !== '' && strlen($part) < STEP);
        try {
            $before = $this->n;
            $this->n += strlen($part);
            $d = $this->follow->size($this->n);
            if (!$d?->block) {
                $d = $this->look?->add(substr($part, 0, max(0, $this->max - $before)));
                if ($d === null && ($more === '' || $this->n > $this->max)) { // what comes after the limit is the app's own business
                    $d = $this->look?->end();
                }
            }
        } catch (\Throwable) {
            $d = null; // fail open
        }
        if ($d?->block) {
            $this->refused = $d;
            return;
        }
        if ($d !== null || $this->n > $this->max) {
            $this->look = null;
        }
        if ($more === '' || ($this->look === null && $this->n > $this->max)) {
            $this->follow = null;
        }
        [$this->start, $this->used] = [$part, 0];
    }

    public function read($length): string
    {
        if ($this->start === '' && $this->follow !== null && $this->rest !== null && $this->refused === null) {
            $this->next();
        }
        if ($this->refused !== null) {
            throw new \RuntimeException('The connection was closed before the whole request was read.');
        }
        if ($this->start === '') {
            $out = $this->rest === null ? '' : $this->rest->read($length);
        } else {
            $out = substr($this->start, $this->used, $length);
            $this->used += strlen($out);
            if ($this->used >= strlen($this->start)) {
                $this->start = '';
            }
        }
        $this->at += strlen($out);
        return $out;
    }

    public function eof(): bool
    {
        if ($this->start !== '' || $this->refused !== null) {
            return false;
        }
        if ($this->rest === null || !$this->rest->eof()) {
            return $this->rest === null;
        }
        if ($this->follow !== null) {
            $this->next(); // the end counts too: what was sent may only now be an attack
        }
        return $this->refused === null;
    }

    public function getContents(): string
    {
        if ($this->follow !== null) {
            $out = '';
            while (!$this->eof()) {
                $out .= $this->read(STEP);
            }
            return $out;
        }
        $out = ($this->start === '' ? '' : substr($this->start, $this->used)) . $this->rest?->getContents();
        $this->start = '';
        $this->at += strlen($out);
        return $out;
    }

    public function __toString(): string
    {
        return $this->getContents();
    }

    public function tell(): int
    {
        return $this->at;
    }

    public function getSize(): ?int
    {
        return $this->rest?->getSize();
    }

    public function isReadable(): bool
    {
        return $this->rest !== null;
    }

    public function isSeekable(): bool
    {
        return false;
    }

    public function isWritable(): bool
    {
        return false;
    }

    public function seek($offset, $whence = SEEK_SET): void
    {
        throw new \RuntimeException('This stream can only be read once.');
    }

    public function rewind(): void
    {
        $this->seek(0);
    }

    public function write($string): int
    {
        throw new \RuntimeException('This stream can only be read.');
    }

    public function getMetadata($key = null): mixed
    {
        $all = ['seekable' => false] + (array) $this->rest?->getMetadata();
        return $key === null ? $all : $all[$key] ?? null;
    }

    public function close(): void
    {
        $this->rest?->close();
        [$this->start, $this->rest, $this->follow] = ['', null, null];
    }

    /** @return resource|null all that is left, as a file of its own, since the stream below no longer has its start */
    public function detach()
    {
        $f = $this->rest === null ? false : fopen('php://temp', 'w+b');
        if ($f === false) {
            return null;
        }
        while (!$this->eof() && ($part = $this->read(65_536)) !== '') {
            fwrite($f, $part);
        }
        rewind($f);
        $this->close();
        return $f;
    }
}
