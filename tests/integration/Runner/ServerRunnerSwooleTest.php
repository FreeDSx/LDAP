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

namespace Tests\Integration\FreeDSx\Ldap\Runner;

use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SingleProcessTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\StraySignalTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SwooleRunnerTrait;

/**
 * Runs the shared runner suite against the Swoole ServerRunner.
 */
final class ServerRunnerSwooleTest extends ServerRunnerLimitsTestCase
{
    use SingleProcessTestsTrait;
    use StraySignalTestsTrait;
    use SwooleRunnerTrait;
}
