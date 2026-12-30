<?php

declare(strict_types=1);

namespace Doxa\Guard;

/**
 * Rules that update themselves (plan section 8), for the PHP guard. The rules
 * bundle at a link is signed by Doxa (Ed25519, the same bundle the JavaScript,
 * Python and Go guards read); only data is fetched, never code. A bundle that
 * is unsigned, signed by another key, older than the one in use, or invalid is
 * ignored and the last good rules stay. A bundle cannot change whether Shield
 * blocks unless the owner allows it.
 *
 * PHP starts fresh for every request, so the last verified rules are kept in
 * the Store and the link is fetched again at most every $refreshSec seconds:
 *
 *   $cfg = Doxa\Guard\RemoteRules::load('https://.../doxa-shield.signed.json', 'PUBLIC_KEY_BASE64',
 *            Doxa\Guard\load_config(__DIR__ . '/../doxa-shield.json'));
 *   Doxa\Guard\protect(new Doxa\Guard\Guard($cfg));
 */
final class RemoteRules
{
    /**
     * Doxa's production signing public keys, built into the guard.
     * current signs today; next is published ahead of a key change. A guard trusts ONLY these; the
     * /.well-known listing is for visibility, never a trust root.
     */
    public const DOXA_SHIELD_KEYS = [
        ['id' => 'de752089923d', 'publicKey' => '1TfWlD4SxfOh136IE37jD+K8RFnjqp81Go2EiT+X3EI=', 'use' => 'current'],
        ['id' => '6edc534ef67f', 'publicKey' => '1ZoLNgAlAclrjJC4qCS3ca4h0+EF/xxGaV1zx9rGi0w=', 'use' => 'next'],
    ];

    /** The base64 public key to check a bundle with. With a keyId, only the built-in key with that id (an
     *  unknown id returns null, so the bundle is refused). Without one, the current key. */
    public static function selectBuiltinKey(array $keys, ?string $keyId): ?string
    {
        if ($keyId !== null && $keyId !== '') {
            foreach ($keys as $k) {
                if (($k['id'] ?? null) === $keyId) {
                    return $k['publicKey'] ?? null;
                }
            }
            return null;
        }
        foreach ($keys as $k) {
            if (($k['use'] ?? null) === 'current') {
                return $k['publicKey'] ?? null;
            }
        }
        return $keys[0]['publicKey'] ?? null;
    }

    /** The one link Shield fetches rules from. DOXA_URL overrides only the host (Doxa's own testing). */
    public static function cloudRulesUrl(?string $doxaUrl = null): string
    {
        return self::cloudUrl($doxaUrl, '/api/shield/rules');
    }

    /** Where Shield reports what it caught. $doxaUrl is as in cloudRulesUrl(). */
    public static function cloudEventsUrl(?string $doxaUrl = null): string
    {
        return self::cloudUrl($doxaUrl, '/api/ingest/events');
    }

    private static function cloudUrl(?string $doxaUrl, string $path): string
    {
        $base = trim((string) ($doxaUrl ?? (getenv('DOXA_URL') ?: '')));
        if ($base === '') {
            $base = 'https://app.doxa.tech';
        }
        $p = parse_url($base);
        if (isset($p['scheme'], $p['host'])) {
            return $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '') . $path;
        }
        return rtrim($base, '/') . $path;
    }

    /** What attacks look like comes beside the config, since older guards don't know it; the guard takes it with the config. */
    private static function withPatterns(array $payload): array
    {
        if (!empty($payload['patterns'])) {
            $payload['config']['patterns'] = $payload['patterns'];
        }
        return $payload;
    }

    private static function issuedMs(array $payload): ?int
    {
        try {
            $at = $payload['issuedAt'] ?? null;
            return is_string($at) && $at !== '' ? (int) round(((float) (new \DateTimeImmutable($at))->format('U.u')) * 1000) : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Decide whether to apply a signed bundle. Returns [payload|null, code], the code one of:
     * ok, unknown_key, bad_signature, invalid_rules, another_app, not_newer, stale. Trust comes only from
     * $keys (the built-in copies), selected by the bundle's keyId.
     *
     * @return array{0: ?array, 1: string}
     */
    public static function decideBundle(array $state, array $bundle, array $keys, int $maxAgeMs = 0, ?int $nowMs = null): array
    {
        $nowMs ??= (int) round(microtime(true) * 1000);
        if (!is_string($bundle['payload'] ?? null) || !is_string($bundle['signature'] ?? null)) {
            return [null, 'bad_signature'];
        }
        $pub = self::selectBuiltinKey($keys, $bundle['keyId'] ?? null);
        if ($pub === null) {
            return [null, 'unknown_key'];
        }
        $key = base64_decode($pub, true);
        $sig = base64_decode($bundle['signature'], true);
        if ($key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $sig === false || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($sig, $bundle['payload'], $key)) {
            return [null, 'bad_signature'];
        }
        $payload = json_decode($bundle['payload'], true);
        if (!is_array($payload) || !is_int($payload['version'] ?? null) || $payload['version'] < 1 || ($issuedMs = self::issuedMs($payload)) === null) {
            return [null, 'invalid_rules'];
        }
        if (validate(is_array($payload['config'] ?? null) ? $payload['config'] : [])) {
            return [null, 'invalid_rules'];
        }
        $payload = self::withPatterns($payload);
        $app = $payload['app'] ?? null;
        $stateApp = $state['app'] ?? null;
        // App-id pin first (a swapped key can't load another app's rules), then the floor, then max age.
        if (is_string($stateApp) && $stateApp !== '' && is_string($app) && $app !== $stateApp) {
            return [null, 'another_app'];
        }
        if ($payload['version'] <= (int) ($state['version'] ?? 0)) {
            return [null, 'not_newer'];
        }
        $stateIssued = (int) ($state['issuedMs'] ?? 0);
        if ($stateIssued !== 0 && $issuedMs <= $stateIssued) {
            return [null, 'not_newer'];
        }
        if ($maxAgeMs !== 0 && ($nowMs - $issuedMs) > $maxAgeMs) {
            return [null, 'stale'];
        }
        return [$payload, 'ok'];
    }

    /** Check the signature and contents. Throws with a plain reason when the bundle must not be used. */
    public static function verify(array $bundle, string $publicKeyB64): array
    {
        if (!is_string($bundle['payload'] ?? null) || !is_string($bundle['signature'] ?? null)) {
            throw new \InvalidArgumentException('The rules bundle is not in the expected shape.');
        }
        $key = base64_decode($publicKeyB64, true);
        $sig = base64_decode($bundle['signature'], true);
        if ($key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new \InvalidArgumentException('The public key is not a 32-byte Ed25519 key.');
        }
        if ($sig === false || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES || !sodium_crypto_sign_verify_detached($sig, $bundle['payload'], $key)) {
            throw new \InvalidArgumentException('The rules bundle is not signed by the expected key.');
        }
        $payload = json_decode($bundle['payload'], true);
        if (!is_array($payload) || !is_int($payload['version'] ?? null) || $payload['version'] < 1) {
            throw new \InvalidArgumentException('The rules bundle has no valid version.');
        }
        if (self::issuedMs($payload) === null) {
            throw new \InvalidArgumentException('The rules bundle has no valid issue time.');
        }
        $problems = validate(is_array($payload['config'] ?? null) ? $payload['config'] : []);
        if ($problems) {
            throw new \InvalidArgumentException('The rules bundle has invalid rules: ' . implode(' ', $problems));
        }
        return self::withPatterns($payload);
    }

    /**
     * The rules to use for this request: the newest verified bundle, else $initial.
     *
     * @param bool $allowRemoteEnforce let the bundle decide whether Shield blocks; without it, $initial does, both ways
     * @param callable|null $fetch fn(string $url): ?string, for tests or a custom HTTP client
     * @param callable|null $onError fn(string $message): void
     * @param callable|null $onSkipped the same, for each access rule in newly taken rules that this guard can't follow. The other
     *   rules are in force, so nothing went wrong; without this one, $onError gets it
     */
    public static function load(
        string $url,
        string $publicKeyB64,
        array $initial,
        ?Store $store = null,
        int $refreshSec = 50,
        bool $allowRemoteEnforce = false,
        ?callable $fetch = null,
        ?callable $onError = null,
        ?int $now = null,
        ?callable $onSkipped = null,
    ): array {
        $get = static function (int $version, int $skipped) use ($fetch, $url): array {
            $raw = $fetch ? $fetch($url) : self::get($url, self::about(null, $skipped));
            return [$raw === null ? 0 : 200, $raw];
        };
        // The one key there is, whatever name the bundle gives it.
        $decide = static fn (array $state, array $bundle, bool $fresh, int $nowMs): array => self::decideBundle($state, ['keyId' => null] + $bundle, [['publicKey' => $publicKeyB64, 'use' => 'current']], 0, $nowMs);
        return self::current('rules-' . app_id(), "$url|$publicKeyB64", $initial, $store, $refreshSec, $allowRemoteEnforce, $get, $decide, $onError, $onSkipped ?? $onError, $now);
    }

    /**
     * The rules to use for this request, from Doxa Cloud: the newest verified bundle for this app, else
     * $initial. Fetches with the app key and If-None-Match; verifies with the built-in keys; pins the app.
     * On 304 or any trouble the last good rules (in the Store) stay in force.
     *
     * @param int $refreshSec how old the rules may get before they are fetched again; PHP_INT_MAX never fetches
     * @param bool $allowRemoteEnforce let the dashboard decide whether Shield blocks; without it, $initial does, both ways
     * @param callable|null $fetch fn(string $url, ?string $bearer, int $version, string $about): array{0:int,1:?string}
     * @param callable|null $onError fn(string $message): void
     * @param int|null $trust how many proxies in front of the app are trusted; Doxa is told, with what this guard can do
     * @param callable|null $onSkipped as in load()
     */
    public static function loadCloud(
        array $initial,
        ?string $appKey = null,
        array $keys = self::DOXA_SHIELD_KEYS,
        ?string $doxaUrl = null,
        ?Store $store = null,
        int $refreshSec = 50,
        bool $allowRemoteEnforce = true,
        ?callable $fetch = null,
        ?callable $onError = null,
        int $maxAgeMs = 604800000,
        ?int $now = null,
        ?int $trust = null,
        ?callable $onSkipped = null,
    ): array {
        $appKey ??= (getenv('DOXA_KEY') ?: null);
        $url = self::cloudRulesUrl($doxaUrl);
        $get = static fn (int $version, int $skipped): array => $fetch ? $fetch($url, $appKey, $version, self::about($trust, $skipped)) : self::cloudGet($url, $appKey, $version, self::about($trust, $skipped));
        $decide = static fn (array $state, array $bundle, bool $fresh, int $nowMs): array => self::decideBundle($state, $bundle, $keys, $fresh ? $maxAgeMs : 0, $nowMs);
        return self::current('rules-' . app_id($appKey), $url, $initial, $store, $refreshSec, $allowRemoteEnforce, $get, $decide, $onError, $onSkipped ?? $onError, $now);
    }

    /** What this guard says of itself when it asks for rules, so that the dashboard knows which ones it can follow. */
    public static function about(?int $trust, int $skipped = 0): string
    {
        return 'php/' . VERSION . '; access=1' . ($trust === null ? '' : "; trust=$trust") . "; skipped=$skipped";
    }

    /** Why a bundle was not taken, by decideBundle()'s code. */
    private const WHY = [
        'unknown_key' => 'the bundle is signed by a key this guard does not have built in',
        'bad_signature' => 'the bundle is not signed by the expected key',
        'invalid_rules' => 'the bundle has invalid rules',
        'another_app' => 'the bundle is for another app',
        'stale' => 'the bundle is older than allowed',
    ];

    /**
     * What load() and loadCloud() share: the rules in the store, fetched again when it is time to, by one process only.
     * The store keeps the whole signed bundle, and its signature is checked again each time it is read.
     *
     * @param callable $get fn(int $version, int $skipped): array{0:int,1:?string} status and body, given the version in use and how many of its access rules are skipped
     * @param callable $decide fn(array $state, array $bundle, bool $fresh, int $nowMs): array{0:?array,1:string}, $fresh when just fetched
     */
    private static function current(string $group, string $id, array $initial, ?Store $store, int $refreshSec, bool $allowRemoteMode, callable $get, callable $decide, ?callable $onError, ?callable $onSkipped, ?int $now): array
    {
        $store ??= default_store();
        $now ??= time();
        $keep = 7 * 86400;
        $kept = $store->get($group, $id, $now) ?? [];
        $bundle = $kept['bundle'] ?? null;
        $rules = is_array($bundle) ? $decide([], $bundle, false, $now * 1000)[0] : null;
        if ($refreshSec !== PHP_INT_MAX && $now >= ($kept['next'] ?? 0)) {
            // Claimed first, so a slow or broken link is tried once per period and not by every request. With a random
            // spread, so that many servers do not all ask in the same second.
            $mine = false;
            $next = $now + $refreshSec + random_int(0, min(10, intdiv($refreshSec, 5)));
            $store->update($group, $id, $keep, $now, static function (?array $v) use ($now, $next, $bundle, $rules, &$mine): ?array {
                $mine = $now >= ($v['next'] ?? 0);
                // One that no longer checks out is dropped, or its version could keep a good one out.
                $v = $rules === null && ($v['bundle'] ?? null) === $bundle ? [] : $v ?? [];
                return $mine ? ['next' => $next] + $v : null;
            });
            $taken = [];
            try {
                [$status, $raw] = $mine ? $get($rules['version'] ?? 0, count(skipped_rules($rules['config'] ?? $initial))) : [304, null];
                if ($status !== 304) { // 304 = nothing changed
                    if ($status !== 200 || $raw === null) {
                        throw new \RuntimeException($status ? "the rules service answered $status" : 'the rules service could not be reached');
                    }
                    $bundle = json_decode($raw, true);
                    $bundle = is_array($bundle) ? $bundle : [];
                    $state = $rules === null ? [] : ['version' => $rules['version'], 'issuedMs' => self::issuedMs($rules), 'app' => $rules['app'] ?? null];
                    [$new, $code] = $decide($state, $bundle, true, $now * 1000);
                    if ($code === 'ok') {
                        $rules = $taken = $new;
                        $entry = ['version' => $new['version'], 'bundle' => array_intersect_key($bundle, ['payload' => 1, 'signature' => 1, 'keyId' => 1])];
                        // Not over newer rules that another process fetched meanwhile.
                        $store->update($group, $id, $keep, $now, static fn (?array $v): ?array => $entry['version'] > ($v['version'] ?? 0) ? $entry + ($v ?? []) : null);
                    } elseif ($code !== 'not_newer') {
                        throw new \RuntimeException(self::WHY[$code] ?? $code);
                    }
                }
            } catch (\Throwable $e) {
                if ($onError) {
                    $onError('Kept the current rules: ' . $e->getMessage() . '.');
                }
            }
            foreach ($onSkipped === null ? [] : skipped_rules($taken['config'] ?? []) as $why) {
                $onSkipped($why);
            }
        }
        $config = $rules['config'] ?? null;
        if ($config === null) {
            return $initial;
        }
        // A bundle brings rules. Whether they block is the owner's choice where they made one: neither on nor off by itself.
        return $allowRemoteMode ? $config : ['mode' => $initial['mode']] + $config;
    }

    /** @return array{0:int,1:?string} [status, body] */
    private static function cloudGet(string $url, ?string $bearer, int $version, string $about): array
    {
        $headers = ['Accept: application/json', "x-doxa-guard: $about"];
        if ($bearer) {
            $headers[] = 'Authorization: Bearer ' . $bearer;
        }
        if ($version > 0) {
            $headers[] = 'If-None-Match: "' . $version . '"';
        }
        return self::http('GET', $url, $headers, null, 5.0);
    }

    /**
     * One request to Doxa. Never follows a redirect, so the app key cannot be sent on to another host.
     *
     * @param list<string> $headers
     * @return array{0:int,1:?string} [status, body]; status 0 when there was no answer
     */
    public static function http(string $method, string $url, array $headers, ?string $body, float $timeout): array
    {
        if (!preg_match('~^https?://~i', $url)) {
            return [0, null];
        }
        $headers[] = 'User-Agent: doxa-guard-php';
        if (function_exists('curl_init')) {
            $c = curl_init($url);
            curl_setopt_array($c, [
                CURLOPT_CUSTOMREQUEST => $method,
                CURLOPT_HTTPHEADER => [...$headers, 'Expect:'],
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_TIMEOUT_MS => (int) ($timeout * 1000),
                CURLOPT_NOSIGNAL => true,
            ] + ($body === null ? [] : [CURLOPT_POSTFIELDS => $body]));
            $raw = curl_exec($c);
            return [is_string($raw) ? (int) curl_getinfo($c, CURLINFO_RESPONSE_CODE) : 0, is_string($raw) ? $raw : null];
        }
        $ctx = stream_context_create(['http' => ['method' => $method, 'timeout' => $timeout, 'header' => implode("\r\n", $headers), 'content' => (string) $body, 'ignore_errors' => true, 'follow_location' => 0]]);
        $f = @fopen($url, 'rb', false, $ctx);
        if ($f === false) {
            return [0, null];
        }
        $raw = stream_get_contents($f, 2_000_000);
        $status = 0;
        foreach (stream_get_meta_data($f)['wrapper_data'] ?? [] as $h) {
            if (is_string($h) && preg_match('~^HTTP/\S+\s+(\d{3})~', $h, $m)) {
                $status = (int) $m[1];
            }
        }
        fclose($f);
        return [$status, $raw === false ? null : $raw];
    }

    private static function get(string $url, string $about): ?string
    {
        if (!preg_match('~^https?://~i', $url)) {
            return null;
        }
        $ctx = stream_context_create(['http' => ['timeout' => 5, 'header' => "Accept: application/json\r\nUser-Agent: doxa-guard-php\r\nx-doxa-guard: $about\r\n", 'ignore_errors' => false]]);
        $raw = @file_get_contents($url, false, $ctx, 0, 2_000_000);
        return $raw === false ? null : $raw;
    }
}
