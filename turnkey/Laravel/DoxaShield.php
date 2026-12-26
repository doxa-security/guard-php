<?php

declare(strict_types=1);

namespace Doxa\Laravel;

use Doxa\BlockResponse;
use Doxa\Guard\Decision;
use Doxa\Shield;

use function Doxa\Guard\block_page;

use const Doxa\Guard\BLOCKED_BANNER;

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
        $guard = $decision = null;
        try {
            $guard = $this->shield->guard();
            $path = (string) $request->getPathInfo(); // as sent, without the folder the app is in
            if ($guard !== null && !$this->shield->isAllowed($path)) {
                $method = (string) $request->getMethod();
                $ua = $request->headers->get('User-Agent') ?: null;
                $ip = $this->shield->clientIp((string) ($request->headers->get('X-Forwarded-For') ?? ''), (string) ($request->server->get('REMOTE_ADDR') ?? ''));
                // Not getQueryString() first: that puts the query in order, and drops what a name is given twice.
                $query = (string) ($request->server->get('QUERY_STRING') ?? $request->getQueryString() ?? '');
                $decision = $guard->check($ip, $method, $path, $query, $ua, $request->headers->get('Accept-Language') ?: null);
                if ($decision->block) {
                    $response = $this->block($decision);
                    $guard->record($ip, $method, $path, $decision->status, 0.0, $ua, $decision);
                    return $response;
                }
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
                $guard->record($ip, $method, $path, $status, (microtime(true) - $started) * 1000, $ua, $decision);
            }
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
