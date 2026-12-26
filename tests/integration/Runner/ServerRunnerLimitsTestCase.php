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

use Tests\Integration\FreeDSx\Ldap\Runner\Concern\BackgroundTaskTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\ReloadTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\RequestBudgetTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\RequestLimitsTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SessionEndingLimitTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\StorageMemoryTestsTrait;

/**
 * The limits every server runner holds requests to, and the reloads and background tasks it runs.
 */
abstract class ServerRunnerLimitsTestCase extends ServerRunnerTestCase
{
    use RequestLimitsTestsTrait;
    use RequestBudgetTestsTrait;
    use SessionEndingLimitTestsTrait;
    use ReloadTestsTrait;
    use StorageMemoryTestsTrait;
    use BackgroundTaskTestsTrait;
}
