<?php

declare(strict_types=1);

namespace Doxa;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function Doxa\Guard\judge_psr;
use function Doxa\Guard\psr_answer;
use function Doxa\Guard\psr_block;
use function Doxa\Guard\psr_caller;
use function Doxa\Guard\psr_handle;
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
        $guard = $decision = $seen = $response = null;
        try {
            [$path, $query] = psr_target($request);
            $guard = $this->shield->guard($path);
            if ($guard !== null && !$this->shield->isAllowed($path)) {
                $method = $request->getMethod();
                $ua = $request->getHeaderLine('User-Agent') ?: null;
                $peer = (string) ($request->getServerParams()['REMOTE_ADDR'] ?? '');
                $ip = $this->shield->clientIp($request->getHeaderLine('X-Forwarded-For'), $peer);
                $fingerprint = $this->shield->fingerprint($peer, static fn (string $name): array => $request->getHeader($name));
                $decision = judge_psr($guard, $ip, $method, $path, $query, $ua, $request, $text, $fingerprint, psr_caller($request, $this->shield->proxies()));
                if ($decision->block) {
                    $response = psr_block($decision, $this->responses);
                    $guard->record($ip, $method, $path, $decision->status, 0.0, $ua, $decision);
                    return $response;
                }
                $seen = !$this->shield->watches($method, $path) ? null : [
                    'ip' => $ip, 'host' => $request->getHeaderLine('X-Forwarded-Host') ?: $request->getHeaderLine('Host'),
                    'method' => $method, 'path' => $path, 'query' => $query, 'userAgent' => $ua, 'body' => $text,
                    'authorization' => $request->getHeaderLine('Authorization'), 'cookie' => $request->getHeaderLine('Cookie'), 'type' => $request->getHeaderLine('Content-Type'),
                ];
            }
        } catch (\Throwable $e) {
            $this->shield->report('Doxa Shield passed a request through after an error: ' . $e->getMessage());
            $decision = null;
        }

        $started = microtime(true);
        $status = 500; // what the app answers when it throws
        try {
            $response = psr_handle($request, $handler, $this->responses, $decision);
            $status = $response->getStatusCode();
            return $response;
        } finally {
            if ($decision !== null) {
                $ms = (microtime(true) - $started) * 1000;
                $guard->record($ip, $method, $path, $status, $ms, $ua, $decision);
                if ($seen !== null && !$decision->block) { // it may have been refused while the app read it
                    $this->shield->seen($seen + ['status' => $status, 'ms' => $ms, 'answer' => $response === null ? null : psr_answer($response)]);
                }
            }
        }
    }
}
