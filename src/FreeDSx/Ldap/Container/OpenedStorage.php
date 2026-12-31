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
 * The services a container keeps to use storage that another one already opened.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OpenedStorage
{
    /**
     * @param array<class-string, object> $instances
     */
    public function __construct(private array $instances) {}

    /**
     * @return array<class-string, object>
     */
    public function instances(): array
    {
        return $this->instances;
    }
}
