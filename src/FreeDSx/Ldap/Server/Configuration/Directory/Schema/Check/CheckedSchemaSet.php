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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check;

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSet;

/**
 * A schema set with what its definitions are checked against.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CheckedSchemaSet
{
    /**
     * @param Schema $shipped What the server defines itself.
     * @param Schema $complete What the server would serve with every set.
     * @param list<SchemaSet> $earlier The sets already checked.
     */
    public function __construct(
        public SchemaSet $set,
        public Schema $shipped,
        public Schema $complete,
        public array $earlier = [],
    ) {}

    /**
     * @return list<AttributeType>
     */
    public function attributeTypes(): array
    {
        return $this->set->definitions->getAttributeTypes();
    }

    /**
     * @return list<ObjectClass>
     */
    public function objectClasses(): array
    {
        return $this->set->definitions->getObjectClasses();
    }
}
