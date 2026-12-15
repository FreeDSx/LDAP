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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex;

use FreeDSx\Ldap\Exception\RuntimeException;

/**
 * The substring index chosen when the storage first connected, and whether that start may switch to a new one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SubstringIndexSelection
{
    private ?SubstringIndexInterface $index = null;

    private bool $switchAllowed = false;

    /**
     * Lets the next start take the configured index over the recorded one, for a rebuild that records it.
     */
    public function allowSwitch(): void
    {
        $this->switchAllowed = true;
    }

    public function allowsSwitch(): bool
    {
        return $this->switchAllowed;
    }

    public function select(SubstringIndexInterface $index): void
    {
        $this->index = $index;
    }

    public function isSelected(): bool
    {
        return $this->index !== null;
    }

    /**
     * @throws RuntimeException when read before the storage has connected
     */
    public function index(): SubstringIndexInterface
    {
        if ($this->index === null) {
            throw new RuntimeException('The substring index is chosen when the storage first connects.');
        }

        return $this->index;
    }
}
