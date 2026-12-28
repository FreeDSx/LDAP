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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

/**
 * Runs a server runner suite on fibers.
 */
trait FiberRunnerTrait
{
    use AnyPlatformRunnerTrait;

    protected static function runnerArgs(): array
    {
        return ['--runner=fiber'];
    }
}
