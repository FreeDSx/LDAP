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

namespace Tests\Support\FreeDSx\Ldap\Protocol;

use FreeDSx\Ldap\Protocol\Authorization\ProxyTargetPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;

final class ProxyTargetPolicyFixture
{
    public static function policy(ClockInterface $clock = new SystemClock()): ProxyTargetPolicy
    {
        return new ProxyTargetPolicy(
            new AccountStateEvaluator(
                $clock,
                new FailureLockout($clock),
            ),
            new ManagerElevation(),
        );
    }
}
