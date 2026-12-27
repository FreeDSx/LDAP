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

namespace FreeDSx\Ldap\Server\System\Clock\Sleeper;

/**
 * A sleeper that lets the other clients of the process run while one of them sleeps.
 */
interface YieldingSleeperInterface extends SleeperInterface
{
    /**
     * Lets the others that are ready run once, without waiting for any longer than they take.
     */
    public function yield(): void;
}
