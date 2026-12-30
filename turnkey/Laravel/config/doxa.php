<?php

declare(strict_types=1);

/**
 * Doxa Shield configuration. This is the array Doxa\Shield::make() takes; see README.md for every
 * option. Publish it with:  php artisan vendor:publish --tag=doxa-shield
 */

return [
    // 'enforce' blocks; 'shadow' watches and reports but blocks nothing. Unset, Shield blocks. With a Doxa
    // Cloud key and no mode here, the dashboard's Enforce switch is in charge, and Shield only watches until its
    // first verified rules arrive. A mode set here wins over the dashboard, both ways.
    'mode' => env('DOXA_MODE'),

    // Path prefixes to opt out of guarding. Empty by default: Shield guards the whole site (login and
    // auth endpoints, webhooks, payments and media included). Add a path here only to clear a false
    // positive on its traffic; a path that is, or sits under, one of these is passed straight through.
    'allow' => [
        // '/stripe/webhook',
    ],

    // Signed-in users are checked like everyone else: an attacker can sign in with a stolen password or simply register.

    // How many proxies in front of the app add to X-Forwarded-For: 1 for one load balancer or CDN, 2 for a CDN and
    // then a load balancer, 0 for none. Don't count the nginx or Apache that runs PHP, nor a proxy that Apache's
    // mod_remoteip trusts. Too low and Shield can block everyone behind a proxy; too high and visitors can fake
    // their address.
    'trustProxy' => (int) env('DOXA_TRUST_PROXY', 1),

    // With a TLS edge of your own that passes on JA3 or JA4 fingerprints, an attack bans that client, not everyone who
    // shares its address. The header, and the addresses or ranges of the proxies that write it, with commas between them:
    // only on connections from those is it believed. Unset, none is read.
    'fingerprint' => [
        'header' => env('DOXA_FINGERPRINT_HEADER'),
        'from' => array_values(array_filter(array_map('trim', explode(',', (string) env('DOXA_FINGERPRINT_FROM', ''))))),
    ],

    // Doxa Cloud app key. With it, the rules and Doxa's full list of attack patterns come from Doxa, and what Shield
    // catches is reported there after the response is sent; without it, Shield runs on the starter rules or the
    // 'config' below, and a basic list of patterns.
    'key' => env('DOXA_KEY'),

    // The business check follows the switch on the app's Shield tab. Set this to false to keep it off whatever that says.
    // 'business' => false,

    // Optional: local rules to run instead of Doxa's starter rules: an array, or a path to a
    // doxa-shield.json file.
    // 'config' => storage_path('doxa-shield.json'),

    // Where guard events are written. A file path, your own callable, or false to turn the sink off.
    // With a key, events go to your dashboard as well, whatever is chosen here.
    'report' => storage_path('logs/shield-events.jsonl'),
];
