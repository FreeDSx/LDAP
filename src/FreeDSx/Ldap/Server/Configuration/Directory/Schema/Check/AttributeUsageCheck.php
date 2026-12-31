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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeUsage;

use function sprintf;

/**
 * An attribute has the usage that its other properties require (RFC 4512 4.1.2).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AttributeUsageCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->attributeTypes() as $type) {
            self::assertUsage($type);
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertUsage(AttributeType $type): void
    {
        $isUserAttribute = $type->usage === AttributeUsage::UserApplications;

        if ($type->noUserModification && $isUserAttribute) {
            throw new InvalidArgumentException(sprintf(
                'The attribute "%s" is NO-USER-MODIFICATION and needs an operational USAGE.',
                $type->primaryName(),
            ));
        }

        if ($type->collective && !$isUserAttribute) {
            throw new InvalidArgumentException(sprintf(
                'The attribute "%s" is COLLECTIVE and cannot have an operational USAGE.',
                $type->primaryName(),
            ));
        }
    }
}
