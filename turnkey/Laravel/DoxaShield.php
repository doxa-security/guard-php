<?php

declare(strict_types=1);

namespace Doxa\Laravel;

use Doxa\BlockResponse;
use Doxa\Guard\Caller;
use Doxa\Guard\Decision;
use Doxa\Guard\Sent;
use Doxa\Shield;

use function Doxa\Guard\as_sent;
use function Doxa\Guard\block_page;
use function Doxa\Guard\carries_body;
use function Doxa\Guard\endless;
use function Doxa\Guard\judge;
use function Doxa\Guard\php_has_read;
use function Doxa\Guard\read_on;
use function Doxa\Guard\read_up_to;
use function Doxa\Guard\symfony_answer;

use const Doxa\Guard\BLOCKED_BANNER;
use const Doxa\Guard\MAX_READ;

/**
 * Laravel middleware for Doxa Shield, wired with the safe defaults in Doxa\Shield. Add it to the
 * stack and give it a configured Shield — Doxa\Laravel\ShieldServiceProvider does both for you:
 *
 *   // bootstrap/providers.php (Laravel 11+) or config/app.php providers:
 *   Doxa\Laravel\ShieldServiceProvider::class,
 *   // config/doxa.php:
 *   return ['mode' => env('DOXA_MODE')];
 *   // then put it first in the global stack, in bootstrap/app.php:
 *   ->withMiddleware(fn ($m) => $m->prepend(Doxa\Laravel\DoxaShield::class))
 *
 * Fail-open throughout: only $next($request) (the rest of the app) may throw, and that is the app's
 * own error, left to propagate. Nothing Shield does can turn a served request into a 500.
 *
 * Works against the Symfony HttpFoundation request Laravel uses, by its public methods only, so this
 * class carries no hard dependency on the framework.
 */
final class DoxaShield
{
    public function __construct(private Shield $shield)
    {
    }

    /**
     * @param object $request Illuminate\Http\Request (a Symfony HttpFoundation request)
     * @param callable $next fn($request): mixed
     */
    public function handle(object $request, callable $next): mixed
    {
        $guard = $decision = $seen = $response = $text = null;
        try {
            $path = (string) $request->getPathInfo(); // as sent, without the folder the app is in
            $guard = $this->shield->guard($path);
            if ($guard !== null && !$this->shield->isAllowed($path)) {
                $method = (string) $request->getMethod();
                $ua = $request->headers->get('User-Agent') ?: null;
                $peer = (string) ($request->server->get('REMOTE_ADDR') ?? '');
                $ip = $this->shield->clientIp(implode(',', $request->headers->all('X-Forwarded-For')), $peer);
                $header = static fn (string $name): mixed => $request->headers->all($name);
                $fingerprint = $this->shield->fingerprint($peer, $header);
                // Middleware can change the address, the page and the method on the request object, and a form can name another
                // method in _method. So for the owner's own rules what the server had counts too.
                $server = $request->server;
                $caller = new Caller((string) ($_SERVER['REMOTE_ADDR'] ?? $peer), $this->shield->proxies(), $header,
                    static fn (): array => [as_sent($server->get('REQUEST_URI')), (array) ($server->get('REQUEST_METHOD') ?? [])]);
                // Not getQueryString() first: that puts the query in order, and drops what a name is given twice.
                $query = (string) ($request->server->get('QUERY_STRING') ?? $request->getQueryString() ?? '');
                $length = (string) ($request->headers->get('Content-Length') ?? $request->server->get('CONTENT_LENGTH') ?? '');
                $language = $request->headers->get('Accept-Language') ?: null;
                $decision = judge($guard, $guard->follow($ip, $method, $path), (int) $length,
                    static function (string $body) use ($guard, $ip, $method, $path, $query, $ua, $language, $fingerprint, $caller, &$text): Decision {
                        return $guard->check($ip, $method, $path, $query, $ua, $language, $text = $body, $fingerprint, $caller);
                    },
                    fn (): Sent => $this->sent($request, $method, $length));
                if ($decision->block) {
                    $response = $this->block($decision);
                    $guard->record($ip, $method, $path, $decision->status, 0.0, $ua, $decision);
                    return $response;
                }
                $seen = !$this->shield->watches($method, $path) ? null : [
                    'ip' => $ip, 'host' => $request->headers->get('X-Forwarded-Host') ?: $request->headers->get('Host'),
                    'method' => $method, 'path' => $path, 'query' => $query, 'userAgent' => $ua, 'body' => $text,
                    'authorization' => $request->headers->get('Authorization'), 'cookie' => $request->headers->get('Cookie'), 'type' => $request->headers->get('Content-Type'),
                ];
            }
        } catch (\Throwable $e) {
            $this->shield->report('Doxa Shield passed a request through after an error: ' . $e->getMessage());
            $decision = null;
        }

        $started = microtime(true);
        $status = 500; // what the app answers when it throws
        try {
            $response = $next($request);
            $status = $this->statusOf($response);
            return $response;
        } finally {
            if ($decision !== null) {
                $ms = (microtime(true) - $started) * 1000;
                $guard->record($ip, $method, $path, $status, $ms, $ua, $decision);
                $seen === null || $this->shield->seen($seen + ['status' => $status, 'ms' => $ms, 'answer' => symfony_answer($response)]);
            }
        }
    }

    /**
     * What the request carries. Not getContent(), which would hold all of a large upload in memory: as a stream it is read
     * in stretches, and the request object gives the app the whole of it afterwards. An upload's fields and file names are
     * taken from the request, since PHP has parsed it by then.
     */
    private function sent(object $request, string $method, string $length): Sent
    {
        try {
            $headers = $request->headers;
            if (!carries_body($method, $length, (string) $headers->get('Transfer-Encoding'))) {
                return new Sent();
            }
            $type = (string) $headers->get('Content-Type');
            if (stripos($type, 'multipart/') === 0 && ($request->request->all() || $request->files->all())) {
                $name = static function (mixed $f) use (&$name): mixed {
                    return is_array($f) ? array_map($name, $f) : (is_object($f) ? [method_exists($f, 'getClientOriginalPath') ? $f->getClientOriginalPath() : $f->getClientOriginalName(), $f->getClientMimeType()] : '');
                };
                return new Sent($type, fields: [$name($request->files->all()), $request->request->all()]);
            }
            $stream = $request->getContent(true);
            if (!is_resource($stream) || !($about = stream_get_meta_data($stream))['seekable']) {
                return new Sent();
            }
            $here = (int) $length > 0 || ($about['uri'] ?? '') !== 'php://input' || php_has_read();
            $read = static fn (int $n): string|false => fread($stream, $n);
            $endless = endless($type, $here);
            $bytes = read_up_to($read, $endless);
            rewind($stream); // it may be the request's own
            if ($bytes === '' && $request->request->all()) {
                return new Sent($type, fields: $request->request->all());
            }
            $rest = $endless || strlen($bytes) < MAX_READ ? null : static function (callable $each) use ($stream, $read): void {
                fseek($stream, MAX_READ);
                read_on($read, $each);
                rewind($stream);
            };
            return new Sent($type, (string) $headers->get('Content-Encoding'), $bytes, rest: $rest);
        } catch (\Throwable) {
            return new Sent(); // it can't be read here: the app will find the same
        }
    }

    /** Laravel calls this once the response is sent (and Octane, whose workers live on, after every one). */
    public function terminate(object $request, mixed $response): void
    {
        $this->shield->afterResponse();
    }

    private function statusOf(mixed $response): ?int
    {
        if (is_object($response) && method_exists($response, 'getStatusCode')) {
            $code = $response->getStatusCode();
            return is_int($code) ? $code : null;
        }
        return null;
    }

    /** The shared Doxa block page, as whatever response type the host app has available. */
    private function block(Decision $decision): object
    {
        $body = block_page($decision->status);
        $status = $decision->status ?? 403;
        $headers = ['Content-Type' => 'text/html; charset=utf-8', 'X-Secured-By' => BLOCKED_BANNER];
        if ($decision->retryAfter) {
            $headers['Retry-After'] = (string) $decision->retryAfter;
        }
        if (class_exists(\Illuminate\Http\Response::class)) {
            return new \Illuminate\Http\Response($body, $status, $headers);
        }
        if (class_exists(\Symfony\Component\HttpFoundation\Response::class)) {
            return new \Symfony\Component\HttpFoundation\Response($body, $status, $headers);
        }
        return new BlockResponse($status, $headers, $body);
    }
}
