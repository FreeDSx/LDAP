<?php

declare(strict_types=1);

/**
 * Bootstrap shared by the bench bin scripts. Sets memory_limit and self-reexecs
 * the current PHP process with opcache + function JIT enabled so the benchmark
 * client runs in JIT mode by default.
 *
 * The spawned FreeDSx server gets the same JIT flags via ServerManager. Pass
 * --no-jit on the command line to disable JIT on both sides for an
 * interpreter-mode baseline.
 */

ini_set('memory_limit', '512M');

if (getenv('FREEDSX_BENCH_BOOTSTRAPPED') === '1') {
    return;
}

$rawArgv = $_SERVER['argv'] ?? [];
$argv = [];
if (is_array($rawArgv)) {
    foreach ($rawArgv as $rawArg) {
        if (is_string($rawArg)) {
            $argv[] = $rawArg;
        }
    }
}

/**
 * In multi-driver mode the parent does no hot work — it only orchestrates child
 * workers (each spawned with its own JIT flags). Skipping the JIT re-exec here avoids a
 * segfault observed under JIT when Symfony's Process::stop() tears down the
 * parent-owned server after children exit.
 */
foreach ($argv as $i => $arg) {
    if ($arg === '--driver-processes' && isset($argv[$i + 1]) && (int) $argv[$i + 1] > 1) {
        return;
    }
    if (str_starts_with($arg, '--driver-processes=') && (int) substr($arg, 19) > 1) {
        return;
    }
}

$wantsJit = !in_array(
    '--no-jit',
    $argv,
    true,
);
$opcacheJit = (string) ini_get('opcache.jit');
// A zero buffer leaves any configured mode inactive, as PHP 8.2 and 8.3 ship by default.
$jitBuffered = (string) ini_get('opcache.jit_buffer_size') !== '0';
$opcacheCli = (string) ini_get('opcache.enable_cli') === '1';
$runsFunctionJit = $opcacheCli
    && $jitBuffered
    && in_array(
        $opcacheJit,
        ['function', '1205'],
        true,
    );
$runsNoJit = !$opcacheCli
    || !$jitBuffered
    || in_array(
        $opcacheJit,
        ['', 'disable', 'off', '0'],
        true,
    );

if ($wantsJit ? $runsFunctionJit : $runsNoJit) {
    return;
}

if (!function_exists('pcntl_exec')) {
    fwrite(
        STDERR,
        "warning: pcntl extension unavailable; bench client keeps its current JIT mode. Pass JIT -d flags manually for symmetric numbers.\n",
    );

    return;
}

$jitArgs = $wantsJit
    ? ['-dopcache.enable_cli=1', '-dopcache.jit_buffer_size=128M', '-dopcache.jit=function']
    : ['-dopcache.enable_cli=1', '-dopcache.jit=disable'];
// The re-exec loses the caller's -d flags, and Xdebug's mode is the one that changes what a bench measures.
$xdebugArgs = extension_loaded('xdebug')
    ? ['-dxdebug.mode=' . (string) ini_get('xdebug.mode')]
    : [];

$execArgs = [
    ...$jitArgs,
    ...$xdebugArgs,
    $argv[0],
    ...array_slice($argv, 1),
];

$envs = getenv();
$envs['FREEDSX_BENCH_BOOTSTRAPPED'] = '1';

pcntl_exec(
    PHP_BINARY,
    $execArgs,
    $envs,
);

fwrite(
    STDERR,
    "warning: pcntl_exec failed; bench client keeps its current JIT mode.\n",
);
