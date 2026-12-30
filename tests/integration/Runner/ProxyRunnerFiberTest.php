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
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SharedRequestBudgetTestsTrait;

/**
 * Runs the shared proxy runner suite against the runner that serves every client on fibers.
 */
final class ProxyRunnerFiberTest extends ProxyRunnerTestCase
{
    use FiberRunnerTrait;
    use SharedRequestBudgetTestsTrait;

    protected static function untranslatedStorageArgs(): array
    {
        return [];
    }
}
