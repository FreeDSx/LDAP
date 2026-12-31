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
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\Policy\Stored\CoveredAttributes;

/**
 * The attributes the server limits the reading or writing of.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RestrictedAttributes
{
    public static function contain(
        AttributeType $type,
        Schema $complete,
    ): bool {
        $isGuarded = $type->isConfidential()
            || $type->noUserModification
            || ReservedIdentifiers::contain($type->primaryName());

        if ($isGuarded) {
            return true;
        }

        foreach (CoveredAttributes::PROTECTED as $protected) {
            if ($complete->getAttributeType($protected)?->oid === $type->oid) {
                return true;
            }
        }

        return false;
    }
}
