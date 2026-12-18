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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryIndexShape;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;

/**
 * A configuration reads an in-memory store only if it keys the indexes the store was started with the same way.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class InMemoryIndexesRequirement implements RequirementInterface
{
    public function __construct(
        private MemoryIndexShape $held,
        private MemoryIndexShape $served,
    ) {}

    public function assertMet(): void
    {
        if ($this->held->equals($this->served)) {
            return;
        }

        throw new RuntimeException(
            'The in-memory indexes cannot change on a reload; restart the server to change the linked, back-link or '
            . 'bind name attributes, or how they match.',
        );
    }
}
