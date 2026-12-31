<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process\QueryWorker;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Process\ServerConnection;
use FreeDSx\Ldap\Server\System\Process\ProcessTitle;
use FreeDSx\Ldap\Server\System\Process\Signals\IgnoredSignals;

// The autoloader of the application would also load files that a worker has no use for.
spl_autoload_register(static function (string $class): void {
    $file = __DIR__ . '/../../src/' . strtr($class, '\\', '/') . '.php';

    if (is_file($file)) {
        require $file;
    }
});

(new ProcessTitle())->name('query worker');
// The server still needs this process to finish its requests after a Ctrl+C sent to both.
(new IgnoredSignals())->install();
(new QueryWorker(ServerConnection::open()))->run();
