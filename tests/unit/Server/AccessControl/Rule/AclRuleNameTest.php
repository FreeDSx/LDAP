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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Rule;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\BuiltInRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AclRuleNameTest extends TestCase
{
    private const NAME = 'cn=helpdesk,cn=access,cn=shared';

    #[DataProvider('ruleProvider')]
    public function test_a_rule_has_no_name_until_it_is_given_one(AclRuleInterface $rule): void
    {
        self::assertSame(
            [null, self::NAME],
            [
                $rule->getName(),
                $rule->named(self::NAME)->getName(),
            ],
        );
    }

    #[DataProvider('ruleProvider')]
    public function test_naming_a_rule_changes_nothing_else(AclRuleInterface $rule): void
    {
        self::assertEquals(
            $rule,
            $rule->named(self::NAME)->named(null),
        );
    }

    public function test_limiting_an_attribute_rule_to_reads_or_writes_keeps_its_name(): void
    {
        $rule = AttributeRule::deny(Subject::anyone())->named(self::NAME);

        self::assertSame(
            [self::NAME, self::NAME],
            [
                $rule->forRead()->getName(),
                $rule->forWrite()->getName(),
            ],
        );
    }

    public function test_a_built_in_rule_names_each_of_the_rules_it_is_made_of(): void
    {
        $rules = BuiltInRule::Replicas->naming(
            OperationRule::allow(Subject::anyone()),
            RelocationRule::allow(Subject::anyone()),
        );

        self::assertSame(
            ['built-in:replicas', 'built-in:replicas'],
            array_map(
                static fn(AclRuleInterface $rule): ?string => $rule->getName(),
                $rules,
            ),
        );
    }

    /**
     * @return iterable<string, array{AclRuleInterface}>
     */
    public static function ruleProvider(): iterable
    {
        yield 'operation' => [OperationRule::deny(
            Subject::authenticated(),
            Target::subtree('ou=people,dc=foo,dc=bar'),
            OperationType::Delete,
        )];
        yield 'attribute modify' => [AttributeModifyRule::deny(
            Subject::authenticated(),
            Target::subtree('ou=people,dc=foo,dc=bar'),
            'mail',
        )];
        yield 'attribute' => [AttributeRule::deny(
            Subject::authenticated(),
            Target::subtree('ou=people,dc=foo,dc=bar'),
            'mail',
        )->forWrite()];
        yield 'control' => [ControlRule::deny(
            Subject::authenticated(),
            Target::subtree('ou=people,dc=foo,dc=bar'),
            Control::OID_RELAX_RULES,
        )];
        yield 'extended operation' => [ExtendedOperationRule::deny(
            Subject::authenticated(),
            '1.2.3.4',
        )];
        yield 'relocation' => [RelocationRule::deny(
            Subject::authenticated(),
            Target::subtree('ou=people,dc=foo,dc=bar'),
            RelocationAccess::Out,
        )];
        yield 'confidential' => [ConfidentialAccessRule::deny(
            Subject::authenticated(),
            'userPassword',
        )];
        yield 'filter' => [FilterAccessRule::deny(
            Subject::authenticated(),
            'mail',
        )];
    }
}
