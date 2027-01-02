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

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;

use function array_filter;

/**
 * Drops the attributes the schema marks secret from a record before any audit sink receives it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SecretRedaction
{
    public function __construct(private Schema $schema) {}

    public function apply(ChangeRecord $record): ChangeRecord
    {
        $preImage = $record->change->preImage;

        if ($preImage === null) {
            return $record;
        }
        $kept = array_filter(
            $preImage->getAttributes(),
            fn(Attribute $attribute): bool => !$this->schema->isSecret($attribute->getDescription()),
        );

        return $record->withPreImage(new Entry(
            $preImage->getDn(),
            ...$kept,
        ));
    }
}
