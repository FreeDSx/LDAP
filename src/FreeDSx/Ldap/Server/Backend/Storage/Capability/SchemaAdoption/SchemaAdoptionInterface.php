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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Schema;

/**
 * Whether open storage can be used under another schema.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface SchemaAdoptionInterface
{
    /**
     * @throws InvalidArgumentException when the storage keeps its values in a way the schema does not allow
     */
    public function assertAdoptable(Schema $schema): void;
}
