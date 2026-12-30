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

namespace FreeDSx\Ldap\Container;

/**
 * The services a container built from reloaded options keeps from the one it replaces.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CarriedServices
{
    /**
     * @param array<class-string, object> $instances
     */
    public function __construct(private array $instances = []) {}

    /**
     * These services with the given ones added, each in place of one carried under the same class.
     *
     * @param array<class-string, object> $instances
     */
    public function with(array $instances): self
    {
        return new self($instances + $this->instances);
    }

    /**
     * @return array<class-string, object>
     */
    public function instances(): array
    {
        return $this->instances;
    }
}
