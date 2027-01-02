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

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\StartedWorker;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\WorkerTask;
use FreeDSx\Ldap\Server\System\Process\Signals\IgnoredSignals;

// The arguments would come from the request if a web server ran this file.
if (PHP_SAPI !== 'cli') {
    exit(1);
}

/** @var list<string> $arguments */
$arguments = $_SERVER['argv'];
// The setup file and its objects need the autoloaders of the application.
foreach (array_slice($arguments, 1) as $autoloadFile) {
    require_once $autoloadFile;
}

// The pool tells this process when to stop after a Ctrl+C sent to both.
(new IgnoredSignals())->install();

exit(Container::forWorker(WorkerTask::receive())
    ->get(StartedWorker::class)
    ->run());
