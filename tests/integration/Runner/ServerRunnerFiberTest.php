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

use Tests\Integration\FreeDSx\Ldap\Runner\Concern\FiberRunnerTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SingleProcessTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\StraySignalTestsTrait;

/**
 * Runs the shared runner suite against the runner that serves every client on fibers.
 */
final class ServerRunnerFiberTest extends ServerRunnerLimitsTestCase
{
    use FiberRunnerTrait;
    use SingleProcessTestsTrait;
    use StraySignalTestsTrait;
}
