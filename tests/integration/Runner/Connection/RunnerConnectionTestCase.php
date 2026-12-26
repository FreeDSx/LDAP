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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Connection;

use Tests\Integration\FreeDSx\Ldap\Runner\Concern\ConnectionTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\TlsTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\ServerRunnerTestCase;

/**
 * How every server runner accepts, secures and ends its connections.
 */
abstract class RunnerConnectionTestCase extends ServerRunnerTestCase
{
    use ConnectionTestsTrait;
    use TlsTestsTrait;
}
