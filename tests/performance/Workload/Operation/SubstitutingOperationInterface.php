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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation;

/**
 * An op drawing on state that can run out, which then has another op run in its place.
 */
interface SubstitutingOperationInterface extends OperationInterface
{
    /**
     * The name of the op to run for this draw, which is the op's own name while its state can serve it.
     */
    public function effectiveName(): string;
}
