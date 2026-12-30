# doxa-security/guard (PHP)

Doxa Shield for PHP apps: it looks at each request before your app does, and refuses the ones that are attacks. For
Laravel, any PSR-15 app (Slim, Mezzio) and plain PHP, on PHP 8.1 and later with the sodium extension, and nothing else to
install. Nothing to set up at the edge or in DNS.

## Quick start

Install it first ([how](#install)). Then, in **plain PHP**, at the top of `index.php`:

```php
require '/opt/doxa-guard/autoload.php'; // with Composer: your own vendor/autoload.php

Doxa\Shield::make()->protect();
```

**Slim, Mezzio and other PSR-15 apps.** Slim runs what was added last first, so add Shield last:

```php
$app->add(Doxa\Shield::make()->psr15($responseFactory)); // any PSR-17 ResponseFactoryInterface
```

**Laravel** finds the service provider by itself. Put the middleware first:

```php
// bootstrap/app.php (Laravel 11 and later)
->withMiddleware(function ($middleware) {
    $middleware->prepend(\Doxa\Laravel\DoxaShield::class);
})
```

`php artisan vendor:publish --tag=doxa-shield` gives you `config/doxa.php`, which holds the options below. **This has not
been tried in a real Laravel, Slim or Mezzio app yet**, only through the calls they make to a middleware.

That is all. It blocks from the first request; `Doxa\Shield::make(['mode' => 'shadow'])` only records what it would have
blocked. **Then set `trustProxy`** if anything but one proxy is in front: see [Behind proxies](#behind-proxies).

## Connect it to Doxa

Set `DOXA_KEY` (or `'key'`) to the app key from your dashboard. PHP-FPM hides the server's environment from PHP unless its
pool passes it on (`env[DOXA_KEY] = $DOXA_KEY`). Then:

- **Rules** come from Doxa, signed, and are checked with a key built into the package before they are used. Shield asks
  again about every minute, if there is traffic. Only data is fetched, never code. If Doxa can't be reached, or a set
  of rules doesn't check out, the ones in force stay. Bans survive an update.
- **Attack patterns** come with them: the app gets Doxa's full list, updated without a deploy. Without a key, or before
  the first rules arrive, a basic list protects.
- **Findings** go to your dashboard, in small batches. What can't be sent is dropped, and `onError` hears of it, at most
  once a minute.

Without a key the starter rules below run offline and nothing is sent anywhere. `'cloud' => false` ignores the key.

A finding holds the time, the visitor's address, the method, the path (at most 200 characters), the rule and what it
matched, the name of a known attack tool, and the client's TLS fingerprint if
[your edge passes it on](#people-who-share-an-address). For an attack in the query string or in what was sent it also holds
the piece of text that gives it away: at most 80 characters, with secrets, long numbers and email addresses hidden before it
leaves your app. Never the rest of the request, its cookies or the key.

The signed rules are kept with the counters ([where](#where-it-keeps-things)), and their signature is checked again each
time they are read.

**When it talks to Doxa.** PHP has no background thread, so a request only adds a line to a small file. The rest happens
after a response:

- **PHP-FPM, FrankenPHP and LiteSpeed** close the visitor's connection first, so nobody waits.
- **Laravel** does it in the middleware's `terminate()`, Octane included.
- **Apache's mod_php** can't close the connection first. A request that Shield caught carries the findings, so the attacker
  waits and not a visitor. About once a minute one visitor's connection stays open after the whole page was sent, while
  Shield asks for new rules: usually for a moment, and 5 seconds at most for the rules if Doxa is slow.
- **A worker loop of your own** (RoadRunner, Swoole): use `psr15()`, since `protect()` ends the script when it refuses a
  request. Call `$shield->afterResponse()` after each response and `$shield->flush()` before the worker stops. Without the
  first, one request about every minute does that work before it is answered.

## The business check

Some gaps look like no attack: a price that can be changed, a coupon that works twice, an order that belongs to somebody
else. With a key, Doxa's AI looks for those once a day. It is **on by default**; switch it off on the app's Shield tab, or in
code with `Doxa\Shield::make(['business' => false])`, which wins over the tab. It never blocks anything.

For it, Shield makes a summary of a request and its answer inside your app and sends that to Doxa:

- **Sent:** the time, the method, the path, the status, the time taken, the names of fields, amounts, recent dates, and words
  known to be harmless, such as `paid` or `admin`. Ids become a code, and so does who asked. Of everything else, also in a
  field Shield has never heard of, only the length is sent.
- **Never sent:** passwords, keys, tokens, cookies, card data, names, email and postal addresses, phone numbers, the visitor's
  address, what people write, and files.
- **Doxa deletes it every day** and keeps only the gaps it found. In your app it is never in a file or a log.

It goes out after the response, at most 300 requests a minute from one server. If Doxa can't be reached it is dropped, and
Shield waits 10 minutes.

- **With APCu** the requests of all PHP processes share their batches, so install it if you can. Without it each request sends
  its own, at most 60 a minute and one at a time, and under Apache's mod_php only one goes along each time new rules are fetched.
- **Answers** are looked at when they are JSON of at most 64 KB; of a longer one only that it was long is sent. In plain PHP
  that takes `output_buffering` in php.ini, and an answer that fits in it. Streams and files are never touched. Where the
  answer can't be seen, the request goes alone.

## Which mode counts

| `mode`, or the mode in your `config` | Key | What happens |
| --- | --- | --- |
| `enforce` | with or without | Blocks. The dashboard changes the rules, not the mode. |
| `shadow` | with or without | Only records. The dashboard can't turn blocking on. |
| none | no | Blocks. |
| none | yes | Only records until the first verified rules arrive, then the dashboard decides. |

`mode` wins over the config. With `'cloudManaged' => true` the dashboard decides even though a mode is set. A `mode` that is
neither word is ignored and said on `onError`; if nothing else sets one, Shield only records.

## What the starter rules do

The same in every Doxa guard:

- More than 10 POSTs a minute from one address to sign-in, sign-up, code and password-reset pages, wherever the app has
  them (`/api/admin-login`, `/en/login`): refused with a 429.
- Known attack tools, and requests with no User-Agent: refused.
- Scripts such as curl on `/admin`, `/wp-admin` and `/administrator`: refused.
- Attack strings in what a request carries: a form, JSON, a webhook. Only that request is refused; see
  [What it reads](#what-it-reads).
- Attack strings in the path or query, requests for secret files such as `/.env`, and TRACE or CONNECT: refused. An address
  that keeps at it (3 attack strings, 2 secret files or 2 odd methods in 10 minutes) is banned for 2 minutes, or only the
  client there: see [People who share an address](#people-who-share-an-address).

A repeated ban is twice as long, up to **one hour at most**. Private addresses are never banned, since they are most often a
proxy of your own.

**Signed-in users are checked like everyone else.** An attacker can sign in with a stolen password or simply register.

Refusals are 403, 413 or 429 with a small page that repeats nothing from the request. Each refusal is one event, except what a
banned address or [a block of your own](#block-and-allow-rules) is refused: that is summed, with a `count`. A banned address
gives one event for each page, and a block one for each address, with the first page it asked for.

**Your own rules:** pass `'config'`, an array or the path of a `doxa-shield.json`. With a key they apply until the first
rules from Doxa arrive.

## Block and allow rules

Your own rules on who may come in. Shield asks them before its own. Add them on the dashboard's **Your rules** tab, under
**Block and allow**, from version 1.3.0 of this package:

- A **block rule** refuses addresses, pages, methods, or a mix of them. It can leave some addresses alone ("except") and end
  on a day. `/admin` covers everything under it, and the other ways to write it, such as `/ADMIN` and `/admin.php`. A name
  that goes on, such as `/admin-help` or `/admin.php.bak`, is another page. To close a page, name the page and not only
  a method: a form can ask for another method, and only its first 256 KB are looked at for that. A block is an extra lock:
  keep the sign-in.
- An **allow rule** trusts an address, on every page or on some. Shield's checks, limits and bans don't stop it, but the size
  limit still does. What it lets through is still counted, and attacks among it are shown first.
- When both match, the block wins.

An older version follows only a block of an address on every page, and the tab says so.

**Allow rules and "except" count only when Shield is certain of the address**, because anybody can write one in a header. Run
the address check on that tab first. Until it passes, Shield checks those calls like all others. In PHP:

- With Apache's `mod_remoteip`, neither PHP nor the check can see that the address came from a header. List your own proxies in `RemoteIPInternalProxy` or `RemoteIPTrustedProxy`, and let nobody reach Apache round them. Without such a list Apache believes everybody.
- If your proxy lets headers with an underscore through, PHP takes `X_Forwarded_For` for `X-Forwarded-For`, and anybody can add an address. The check finds that. Let the proxy remove such headers.
- An app in a subfolder, or behind `/index.php/…`, has two paths: the one the visitor sent and the one your framework sees. A block for some pages covers both. An allow rule for some pages needs both on its list.
- If you use `Doxa\Guard\Guard` yourself, pass `caller:` to `check()`: `Doxa\Guard\sent_caller()` or, with PSR-7, `psr_caller()` says how the request came in. `Shield` and the middlewares do that for you.

In a rules file of your own, where no check runs, you state how visitors reach the app:

```json
"access": {
  "hops": 1,
  "proxies": ["10.0.3.0/24"],
  "rules": [
    { "id": "close-admin", "do": "block", "paths": ["/admin"], "except": ["203.0.113.7"] },
    { "id": "our-partner", "do": "allow", "ips": ["198.51.100.20"], "paths": ["/api/partner"], "until": "2027-03-31T00:00:00.000Z" }
  ]
}
```

`hops` is the same number as `trustProxy`, and `proxies` are the addresses that connect to your app. State them only if nobody
can reach the app without going through those proxies; otherwise a visitor can pretend to be on the list. A rule that can't be
read is skipped whole and reported, and the others still count.

## What it reads

Shield reads what each request carries (forms, JSON, webhooks, the fields and file names of an upload), inside your app, to
look for attacks. Doxa gets only the kind of attack, the path, and the short piece of text that gives the attack away, with
secrets hidden. [The business check](#the-business-check) is apart from this.

- **An attack there refuses that request and never bans the address.** A payment company's webhook repeats what its customers
  typed, so a ban would stop every payment.
- **Your app still gets every byte, unchanged**, so a signature over the raw bytes still checks out. A long request is looked
  through to its end, 64 KB at a time, so it is never held in memory whole. That is done before your app runs, or, for a PSR-7
  stream that can be read only once, while your app reads it: when there is an attack, reading fails and the visitor gets the
  403 page.
- **A request over 50 MB is refused** with a 413 page. Set another limit in the dashboard under Shield, or have larger ones
  only reported; without a key, put `"size": {"maxMb": 200, "over": "block"}` (or `"report"`) in your `config`. Raise it if your
  app takes larger uploads. PHP's own `post_max_size` and `upload_max_filesize` still count, whatever the limit here is. What a
  compressed request unpacks to counts as well.
- **What is inside uploaded files is not looked at**, unless its name or type leaves doubt that it is a file. A document may
  well show code.
- A compressed request is checked as it came and, for gzip and deflate when PHP has zlib, unpacked. Your app gets it as it
  was sent.
- Of a live stream without a length, such as sound, nothing waits: plain PHP and Laravel look at only the first part that comes.
  With PSR-15 the rest is looked at as your app reads it.
- A PUT or PATCH with a form is left to `request_parse_body()` in plain PHP 8.4 and later, so only its length is checked there.
- A path in `allow` is not read. If reading fails, the request goes through.

## Behind proxies

Shield reads the visitor's address from `X-Forwarded-For`, counted from the end, because a visitor can write anything
before that. `trustProxy` is a whole number: how many proxies in front of the app **add to that header**.

- `1` (default): one load balancer or CDN.
- `2`: a CDN and then a load balancer, or a CDN and then a proxy that passes HTTP on and adds to the header.
- `0`: the app faces the internet directly.

**Don't count the web server that runs PHP.** nginx (`fastcgi_pass`) and Apache hand the header to PHP as it came and add
nothing. A CDN, then nginx, then PHP-FPM is `1`; nginx and PHP-FPM alone are `0`.

**Apache with mod_remoteip:** don't count the proxies it trusts either. It moves the visitor's address into `REMOTE_ADDR`
and takes it out of the header, so what stays there is what the visitor wrote. With one proxy, or with all of them trusted by
mod_remoteip, set `0`; with `1` anybody could fake their address. PHP can't see that mod_remoteip ran, so Shield can't
do this for you. nginx's `real_ip` leaves the header as it was: count as above.

Get it right. Too low, and Shield sees a proxy's address and can block everyone behind it. Too high, or anything but `0`
with no proxy, and visitors can fake theirs.

### People who share an address

Many people can share one address: a mobile network, an office. A ban on it shuts all of them out. If you have a TLS edge of
your own that passes on each client's JA3 or JA4 fingerprint in a header, name that header and the proxies that write it, and
an attack bans that client at the address, not everybody there:

```php
Doxa\Shield::make([
    'fingerprint' => ['header' => 'x-ja4', 'from' => ['10.0.0.0/8']], // addresses or ranges of your proxies
]);
```

In Laravel, set `DOXA_FINGERPRINT_HEADER` and `DOXA_FINGERPRINT_FROM`, with commas between the addresses. It is off by default.

- **Your edge must overwrite the header** if a visitor sends it, not add a second one. A visitor who can choose a fingerprint
  takes a new one for each attack and is never banned. To PHP `x_ja4` is the same header as `x-ja4`, so drop that one too, if
  your web server doesn't.
- **It is believed only on connections from the proxies in `from`**, going by who really connected (`REMOTE_ADDR`), never by
  `X-Forwarded-For`. Apache's mod_remoteip puts the visitor's address there, so with it no fingerprint is believed.
- **Pass on JA4 if you can.** Browsers shuffle what JA3 is made of, so one browser has many.
- Anything that is no JA3 or JA4, or a header sent twice, counts as none, and the ban is on the address. Shield can't see that
  it was sent twice behind nginx before 1.23 with PHP-FPM, or in PHP's own server before 8.2.25 and 8.3.13: PHP gets only one
  of the two there, and that one is believed.
- Guessing pages and passwords still counts for the whole address, and so do the limits.

## Leaving a path out

`'allow' => ['/api/payments']` leaves that path and everything under it unguarded (not `/api/payments-report`). It is empty
by default, and is meant only for a path whose real traffic trips a rule. A path that only reads as an allowed one after
decoding, such as `/admin/..%2fapi/payments`, is still checked. A blank entry leaves nothing out; `/` leaves out everything.

To skip only one check for calls you know, such as a partner's server that sends no User-Agent, choose **Let it through** on
the dashboard's **Your rules** tab, or put it in your rules file. Everything else still applies to those calls:

```json
"exceptions": [{ "id": "our-partner", "skip": ["no_user_agent"], "paths": ["/api/partner"], "ips": ["203.0.113.7"] }]
```

`skip` takes the kinds of a `bot` rule, the signals of a `behavior` rule, and `rate_limit`. `no_user_agent`,
`script_client` and `fake_browser` may be skipped for the whole app; the others need `paths` or `ips`.

## When something goes wrong

Shield lets the request through. A fault inside it becomes an event with the rule `guard:error`; it never becomes an error
page. Your app runs once for each request it gets, and its own exceptions go on to your framework untouched, counted as
server errors.

`onError` hears of problems in plain words: a config that can't be used (every request is then let through), a rules update
that was refused and why, and findings that don't arrive. The words never hold the key. Without it they go to PHP's error
log.

```php
Doxa\Shield::make(['onError' => fn (string $message) => error_log("Shield: $message")]);
```

In Laravel, `config:cache` can't store functions, so leave `onError` out of `config/doxa.php`.

## Events, records and bans

Events also go to a file, one JSON object a line: `.doxa/shield-events.jsonl` next to your `composer.json` when that is one
folder above the public one, else a file in Shield's private folder. In Laravel, `config/doxa.php` says where. It holds
visitors' addresses, so keep `.doxa/` out of git. Past 10 MB it is renamed to `.1`, one kept. `'report'` takes another
path, a function that gets each event, or `false` for neither.

With `"record": "all"` in the config, `'onRecord'` gets one entry for each request: time, address, method, path, status,
time taken, size where it is known, and User-Agent. With a key, the rules from Doxa decide whether records are kept once
they arrive.

To see and lift bans:

```php
$guard = Doxa\Shield::make()->guard(); // null when the config can't be used

$guard?->banned();                // banned now, with the rule and the end of each ban; with a fingerprint: only that client
$guard?->unban('198.51.100.7');   // lifts every ban there, also of single clients; true when there was one
$guard?->metrics();               // requests checked and blocked, and hits of each rule: only since this object was made
```

Easiest is to do this inside the app. A script sees the same bans only when it runs as PHP's user, with the same temp folder
and the app's key, and never when they are in APCu.

`$guard->check()` also takes a `body:`, the text that a request carries, and a `fingerprint:`. `protect()` and the middleware
read them for you. `Doxa\Guard\protect()` and `Doxa\Guard\Psr15Middleware` are the same without the defaults: they need a
`Doxa\Guard\Guard`, trust no proxy (both take `trustProxy:` and `fingerprint:`), and are not connected to Doxa:

```php
Doxa\Guard\protect(new Doxa\Guard\Guard(
    Doxa\Guard\load_config(__DIR__ . '/../doxa-shield.json'),
    Doxa\Guard\file_sink(__DIR__ . '/../.doxa/shield-events.jsonl'),
));
```

## Where it keeps things

PHP forgets everything between requests, so counters, bans and the rules from Doxa are kept in **APCu** when it is
installed, otherwise in locked files. The files are in a folder in the system's temp folder that only PHP's user can open,
never in a public one. Two apps on one server are kept apart. `'store'` takes a store of your own, and `'spoolDir'` another
folder for findings that wait to be sent.

APCu is empty again after PHP restarts: Shield is then on the starter rules (or your own) and the basic list until Doxa
answers, and bans are gone. The files outlast that.

## What it does not do

- **It takes a crawler's word for its name.** The main guard's Node middleware can check that a crawler's address really
  belongs to it. This one goes by the name, and only to let a GET or HEAD past the bot rules. It never lets an attack string,
  a secret file or a known attack tool through.
- **Each server counts on its own.** All PHP processes of one server share their limits and bans; two servers don't.
- **The first rules come after the first response**, so the first requests of a new server are judged by the starter rules
  and the basic list.
- **In plain PHP it does not look into a form sent with PUT, PATCH or DELETE, on PHP 8.4 and later.** The same goes for
  every form when `enable_post_data_reading` is off. PHP lets such a form be read only once, so your app's own
  `request_parse_body()` would get nothing. This goes by the Content-Type the visitor sends, so check that header before
  you read JSON from such a request. POST is not affected, nor are Laravel and PSR-15 apps.
- **It does not write the daily files** that `doxa traffic` reads.

## Install

Install the package; don't copy its code into your app. A copy gets no new signatures, rules or fixes.

**With Composer.** Add this to your `composer.json`, then run `composer update doxa-security/guard`:

```json
{
  "repositories": [{ "type": "vcs", "url": "https://github.com/doxa-security/guard-php" }],
  "require": { "doxa-security/guard": "^1.1" }
}
```

> **Not on Packagist yet**, so the `repositories` line is needed. Until Doxa publishes it there, do not install a package
> with this name without that line: it is not ours.

**Without Composer.** Unpack a release on the server, outside the public folder:

```sh
curl -fsSL -o doxa-guard.tar.gz https://github.com/doxa-security/guard-php/archive/refs/tags/v1.3.0.tar.gz
mkdir -p /opt/doxa-guard && tar -xzf doxa-guard.tar.gz -C /opt/doxa-guard --strip-components=1
```

Then `require '/opt/doxa-guard/autoload.php'`, as above. To update, do the same with the newer release.

## Licence

Proprietary, not open source: see [LICENSE](LICENSE). You may install and run it to protect your apps with Doxa. The
package holds plain PHP source, and nothing but the guard, its Composer file, this page and the licence.

## Tested on

PHP 8.3 and 8.6, in PHP's own server and in PHP-FPM, and with APCu's shared memory on 8.3. It is written for PHP 8.1 and
later, but has not been run on 8.1, or inside a real Laravel or Octane app.
