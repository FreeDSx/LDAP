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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Mix;

use Tests\Performance\FreeDSx\Ldap\Workload\Operation\Bind\AuthFail;

/**
 * The default mix plus the binds with a wrong password a production directory answers all day.
 */
final readonly class ProductionMix
{
    /**
     * Set against the default mix's total weight of 100.
     */
    private const AUTH_FAIL_WEIGHT = 3;

    public static function spec(): string
    {
        return WorkloadMix::spec([
            ...DefaultMix::weights(),
            AuthFail::class => self::AUTH_FAIL_WEIGHT,
        ]);
    }
}
