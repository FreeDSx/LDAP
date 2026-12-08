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

namespace FreeDSx\Ldap\Server\Initialization\TaskRunner;

use Closure;

/**
 * Runs a directory preparation task in whatever runtime context the server's runner needs for it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface StartupTaskRunnerInterface
{
    public function run(Closure $task): void;
}
