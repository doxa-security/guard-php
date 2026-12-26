<?php

/**
 * Loads Doxa Shield without Composer, from its unpacked package:
 *   require '/opt/doxa-guard/autoload.php';
 * With Composer this file is not used: require vendor/autoload.php as ever.
 */

declare(strict_types=1);

require_once __DIR__ . '/src/Guard.php';

spl_autoload_register(static function (string $class): void {
    foreach (['Doxa\\Guard\\' => 'src', 'Doxa\\' => 'turnkey'] as $prefix => $folder) {
        if (str_starts_with($class, $prefix)) {
            $file = __DIR__ . "/$folder/" . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
            if (is_file($file)) {
                require_once $file;
            }
            return;
        }
    }
});
