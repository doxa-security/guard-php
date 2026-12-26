<?php

declare(strict_types=1);

namespace Doxa\Guard;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * PSR-15 middleware for Laravel (via a PSR bridge), Symfony, Slim, Mezzio and
 * others. Set $trustProxy only behind a proxy that sets X-Forwarded-For:
 * true for one, or how many there are.
 */
final class Psr15Middleware implements MiddlewareInterface
{
    public function __construct(private Guard $guard, private ResponseFactoryInterface $responses, private bool|int $trustProxy = false)
    {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $d = null;
        try {
            $ip = client_address($request->getHeaderLine('X-Forwarded-For'), (string) ($request->getServerParams()['REMOTE_ADDR'] ?? ''), $this->trustProxy);
            $method = $request->getMethod();
            [$path, $query] = psr_target($request);
            $ua = $request->getHeaderLine('User-Agent') ?: null;
            $d = $this->guard->check($ip, $method, $path, $query, $ua, $request->getHeaderLine('Accept-Language') ?: null);
            if ($d->block) {
                $response = psr_block($d, $this->responses);
                $this->guard->record($ip, $method, $path, $d->status, 0.0, $ua, $d);
                return $response;
            }
        } catch (\Throwable $e) {
            say('Doxa Shield passed a request through after an error: ' . $e->getMessage());
            $d = null;
        }
        $started = microtime(true);
        $status = 500; // what the app answers when it throws
        try {
            $response = $handler->handle($request);
            $status = $response->getStatusCode();
            return $response;
        } finally {
            if ($d !== null) {
                $this->guard->record($ip, $method, $path, $status, (microtime(true) - $started) * 1000, $ua, $d);
            }
        }
    }
}
