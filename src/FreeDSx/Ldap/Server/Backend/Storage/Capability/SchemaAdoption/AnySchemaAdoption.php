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

use FreeDSx\Ldap\Schema\Schema;

/**
 * Stands in for storage that keeps nothing of the schema it was opened with.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AnySchemaAdoption implements SchemaAdoptionInterface
{
    public function assertAdoptable(Schema $schema): void {}
}
