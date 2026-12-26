<?php

declare(strict_types=1);

namespace Doxa;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function Doxa\Guard\psr_block;
use function Doxa\Guard\psr_target;

/**
 * PSR-15 middleware wired with Doxa Shield's safe defaults (see Doxa\Shield). Build it with
 * Doxa\Shield::make([...])->psr15($responseFactory) and add it to any PSR-15 app (Slim, Mezzio…).
 *
 * It is fail-open: the only code that can throw is the handler (the rest of the app), and that is
 * left to propagate as the app's own error — everything Shield does is wrapped so the guard can never
 * turn a served request into a 500.
 */
final class ShieldMiddleware implements MiddlewareInterface
{
    public function __construct(private Shield $shield, private ResponseFactoryInterface $responses)
    {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $guard = $decision = null;
        try {
            $guard = $this->shield->guard();
            [$path, $query] = psr_target($request);
            if ($guard !== null && !$this->shield->isAllowed($path)) {
                $method = $request->getMethod();
                $ua = $request->getHeaderLine('User-Agent') ?: null;
                $ip = $this->shield->clientIp($request->getHeaderLine('X-Forwarded-For'), (string) ($request->getServerParams()['REMOTE_ADDR'] ?? ''));
                $decision = $guard->check($ip, $method, $path, $query, $ua, $request->getHeaderLine('Accept-Language') ?: null);
                if ($decision->block) {
                    $response = psr_block($decision, $this->responses);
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
            $response = $handler->handle($request);
            $status = $response->getStatusCode();
            return $response;
        } finally {
            if ($decision !== null) {
                $guard->record($ip, $method, $path, $status, (microtime(true) - $started) * 1000, $ua, $decision);
            }
        }
    }
}
