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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaAdoptionInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

/**
 * An in-memory store can only be used under a schema that keys its indexes the same way.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemorySchemaAdoption implements SchemaAdoptionInterface
{
    /**
     * @param list<string> $keyedAttributes The attributes the store keys by equality.
     */
    public function __construct(
        private MemoryIndexShape $held,
        private array $keyedAttributes,
    ) {}

    public function assertAdoptable(Schema $schema): void
    {
        $needed = MemoryIndexShape::of(
            new LinkedAttributes($schema),
            new MemoryEqualityKeys(
                $schema,
                new AttributeIndexForms(
                    $schema,
                    new EqualityComparatorResolver($schema),
                ),
                $this->keyedAttributes,
            ),
        );

        if ($this->held->equals($needed)) {
            return;
        }

        throw new InvalidArgumentException(
            'In-memory storage cannot add a linked, back-link or bind name attribute while the server runs.',
        );
    }
}
