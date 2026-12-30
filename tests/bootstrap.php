<?php

declare(strict_types=1);

/**
 * Test bootstrap.
 *
 * Resolves the kernel from `vendor/` when this plugin has been
 * composer-installed, and otherwise from a local checkout — which is what makes
 * it possible to develop against an unreleased kernel. "Untestable until
 * release" is how an adapter reaches its first release unexercised.
 *
 * Order, most specific first:
 *   1. HKM_KERNEL_PATH      — an explicit checkout
 *   2. vendor/autoload.php  — composer-installed (CI, after release)
 *   3. ../../../PHP         — the conventional workspace layout
 */

$pluginRoot = \dirname(__DIR__);

spl_autoload_register(static function (string $class) use ($pluginRoot): void {
    $prefix = 'Plugins\\FirebaseCore\\';

    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, \strlen($prefix));
    $path     = $pluginRoot . '/' . str_replace('\\', '/', $relative) . '.php';

    if (is_file($path)) {
        require_once $path;
    }
});

$kernelRoot = getenv('HKM_KERNEL_PATH') ?: null;

if ($kernelRoot === null && is_file($pluginRoot . '/vendor/autoload.php')) {
    require_once $pluginRoot . '/vendor/autoload.php';

    if (interface_exists(\AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort::class)) {
        return;
    }

    fwrite(STDERR, <<<'TXT'

        The installed kernel does not provide HttpClientPort.
        To run the tests against a local kernel checkout instead:

            HKM_KERNEL_PATH=/path/to/hkm-kernel vendor/bin/phpunit


        TXT);
    exit(1);
}

$kernelRoot ??= \dirname($pluginRoot, 3) . '/PHP';

if (!is_dir($kernelRoot . '/src/Kernel')) {
    fwrite(STDERR, \sprintf(
        "\nCannot find the kernel. Looked in %s.\nSet HKM_KERNEL_PATH to a checkout, or run"
        . " `composer install`.\n\n",
        $kernelRoot,
    ));
    exit(1);
}

// The kernel's own `vendor/autoload.php`, not just its `src/`. Autoloading
// `src/` alone is enough for a unit test that constructs a class by hand and is
// NOT enough to boot the kernel: CoreContainer extends
// `PHPShots\Common\Container` from bind-it, which lives under `modules/` as a
// composer path repository. Without this the boot test fails with
// "Class PHPShots\Common\Container not found", which reads like a missing
// dependency of this plugin rather than an incomplete test bootstrap.
if (!is_file($kernelRoot . '/vendor/autoload.php')) {
    fwrite(STDERR, \sprintf(
        "\nFound the kernel at %s but it has no vendor/autoload.php.\nRun `composer install` there"
        . " — the boot test needs bind-it, which is a path repository under modules/.\n\n",
        $kernelRoot,
    ));
    exit(1);
}

require_once $kernelRoot . '/vendor/autoload.php';

spl_autoload_register(static function (string $class) use ($kernelRoot): void {
    $prefix = 'AlfacodeTeam\\PhpServicePlatform\\';

    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, \strlen($prefix));
    $path     = $kernelRoot . '/src/' . str_replace('\\', '/', $relative) . '.php';

    if (is_file($path)) {
        require_once $path;
    }
});

if (is_file($kernelRoot . '/src/Kernel/Support/helpers.php')) {
    require_once $kernelRoot . '/src/Kernel/Support/helpers.php';
}
