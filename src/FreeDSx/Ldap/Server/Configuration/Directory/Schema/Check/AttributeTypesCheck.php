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
use FreeDSx\Ldap\Schema\Schema;

use function sprintf;

/**
 * An attribute has a parent or a syntax, and compares only by matching rules the server has.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AttributeTypesCheck implements SchemaSetCheckInterface
{
    public function check(CheckedSchemaSet $checked): void
    {
        foreach ($checked->attributeTypes() as $type) {
            self::assertParentOrSyntax($type);
            self::assertMatchingRulesKnown(
                $type,
                $checked->complete,
            );
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertParentOrSyntax(AttributeType $type): void
    {
        // RFC 4512 4.1.2: at least one of the two is present.
        if ($type->superTypeOid !== null || $type->syntaxOid !== null) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The attribute "%s" needs a SUP or a SYNTAX.',
            $type->primaryName(),
        ));
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertMatchingRulesKnown(
        AttributeType $type,
        Schema $complete,
    ): void {
        foreach ([$type->equalityOid, $type->orderingOid, $type->substringOid] as $rule) {
            if ($rule === null || $complete->getMatchingRule($rule) !== null) {
                continue;
            }

            throw new InvalidArgumentException(sprintf(
                'The attribute "%s" names the matching rule "%s", which the server does not have.',
                $type->primaryName(),
                $rule,
            ));
        }
    }
}
