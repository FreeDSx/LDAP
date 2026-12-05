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

namespace Tests\Support\FreeDSx\Ldap\Schema;

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRule;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

/**
 * The core schema plus a type whose equality, ordering and substring rules all apply one comparator a test supplies.
 */
final class RuleUnderTestSchema
{
    public const ATTRIBUTE = 'ruleUnderTest';

    public const EQUALITY = 'ruleUnderTestMatch';

    public const ORDERING = 'ruleUnderTestOrderingMatch';

    public const SUBSTRINGS = 'ruleUnderTestSubstringsMatch';

    /**
     * Under the example arc RFC 5612 sets aside for documentation.
     */
    private const ARC = '1.3.6.1.4.1.32473.1';

    public static function options(MatchingRuleComparatorInterface $comparator): ServerOptions
    {
        return TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withMatchingRules(
                [
                    new MatchingRule(
                        self::ARC . '.1',
                        [self::EQUALITY],
                        SyntaxOid::OID_DIRECTORY_STRING,
                        $comparator,
                    ),
                    new MatchingRule(
                        self::ARC . '.2',
                        [self::ORDERING],
                        SyntaxOid::OID_DIRECTORY_STRING,
                        $comparator,
                    ),
                    new MatchingRule(
                        self::ARC . '.3',
                        [self::SUBSTRINGS],
                        SyntaxOid::OID_SUBSTRING_ASSERTION,
                        $comparator,
                    ),
                ],
                new AttributeType(
                    self::ARC . '.4',
                    [self::ATTRIBUTE],
                    equalityOid: self::ARC . '.1',
                    orderingOid: self::ARC . '.2',
                    substringOid: self::ARC . '.3',
                    syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                ),
            ),
        );
    }
}
