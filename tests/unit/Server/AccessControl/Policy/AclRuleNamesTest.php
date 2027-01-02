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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Policy;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\AclRuleNames;
use FreeDSx\Ldap\Server\AccessControl\Policy\BuiltInRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\AnySubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use WeakReference;

final class AclRuleNamesTest extends TestCase
{
    private AclRuleNames $subject;

    private AclRules $rules;

    protected function setUp(): void
    {
        $this->subject = $this->names();
        $this->rules = AclRules::fromEmpty(
            operations: [
                OperationRule::allow(new AnySubjectMatcher()),
            ],
            attributes: [
                AttributeRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    'commonName',
                    'shoeSize',
                )->forRead(),
            ],
            confidential: [
                ConfidentialAccessRule::allow(
                    new AnySubjectMatcher(),
                    '2.5.4.35',
                ),
            ],
            filters: [
                FilterAccessRule::deny(
                    new AnySubjectMatcher(),
                    'surname',
                    'TelephoneNumber',
                ),
            ],
        );
    }

    public function test_attribute_rule_names_are_spelled_by_their_primary_name(): void
    {
        $rule = $this->subject->canonicalize($this->rules)->getAttributeRules()[0];

        self::assertSame(
            ['cn', 'shoesize'],
            $rule->getAttributes(),
        );
    }

    public function test_attribute_modify_rule_names_are_spelled_by_their_primary_name_keeping_the_effect(): void
    {
        $rule = $this->subject->canonicalize(AclRules::fromEmpty(operations: [
            AttributeModifyRule::deny(
                new AnySubjectMatcher(),
                new AnyTargetMatcher(),
                '2.5.4.35',
                'surname',
            ),
        ]))->getOperationRules()[0];

        self::assertInstanceOf(
            AttributeModifyRule::class,
            $rule,
        );
        self::assertSame(
            ['userpassword', 'sn'],
            $rule->getAttributes(),
        );
        self::assertSame(
            Effect::Deny,
            $rule->getEffect(),
        );
    }

    public function test_an_attribute_rule_keeps_its_effect_and_access(): void
    {
        $rule = $this->subject->canonicalize($this->rules)->getAttributeRules()[0];

        self::assertSame(
            Effect::Deny,
            $rule->getEffect(),
        );
        self::assertSame(
            AttributeAccess::Read,
            $rule->getAccess(),
        );
    }

    public function test_confidential_rule_names_are_spelled_by_their_primary_name(): void
    {
        $rule = $this->subject->canonicalize($this->rules)->getConfidentialAccessRules()[0];

        self::assertSame(
            ['userPassword'],
            $rule->getAttributes(),
        );
        self::assertSame(
            Effect::Allow,
            $rule->getEffect(),
        );
    }

    public function test_filter_rule_names_are_spelled_by_their_primary_name_unless_only_case_differs(): void
    {
        $rule = $this->subject->canonicalize($this->rules)->getFilterAccessRules()[0];

        self::assertSame(
            ['sn', 'TelephoneNumber'],
            $rule->getAttributes(),
        );
        self::assertSame(
            Effect::Deny,
            $rule->getEffect(),
        );
    }

    public function test_a_rule_spelled_another_way_keeps_its_own_name(): void
    {
        $rules = $this->subject->canonicalize(AclRules::fromEmpty()->prepend(
            AttributeRule::deny(
                Subject::dn('commonName=user,dc=foo,dc=bar'),
                new AnyTargetMatcher(),
                'surname',
            )->named('no surnames'),
            OperationRule::allow(Subject::dn('commonName=user,dc=foo,dc=bar'))->named('one user'),
            RelocationRule::allow(Subject::dn('commonName=user,dc=foo,dc=bar')),
        ));

        self::assertSame(
            ['no surnames', 'one user', null],
            [
                $rules->getAttributeRules()[0]->getName(),
                $rules->getOperationRules()[0]->getName(),
                $rules->getRelocationRules()[0]->getName(),
            ],
        );
    }

    public function test_rules_naming_no_attributes_are_kept_as_given(): void
    {
        self::assertSame(
            $this->rules->getOperationRules(),
            $this->subject->canonicalize($this->rules)->getOperationRules(),
        );
    }

    /**
     * @param Closure(AclRules): (OperationRuleInterface|AttributeRule|ControlRule|ExtendedOperationRule|ConfidentialAccessRule|RelocationRule|FilterAccessRule) $rule
     */
    #[DataProvider('subjectRuleProvider')]
    public function test_a_subject_dn_naming_a_type_another_way_is_spelled_by_primary_names(
        AclRules $rules,
        Closure $rule,
    ): void {
        self::assertTrue($rule($this->subject->canonicalize($rules))->getSubject()->matches(
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            null,
        ));
    }

    /**
     * @return iterable<string, array{AclRules, Closure}>
     */
    public static function subjectRuleProvider(): iterable
    {
        $user = Subject::dn('commonName=user,dc=foo,dc=bar');

        yield 'an operation rule' => [
            AclRules::fromEmpty(operations: [OperationRule::allow($user)]),
            static fn(AclRules $rules): OperationRuleInterface => $rules->getOperationRules()[0],
        ];
        yield 'an attribute modify rule' => [
            AclRules::fromEmpty(operations: [AttributeModifyRule::allow(
                $user,
                new AnyTargetMatcher(),
                'title',
            )]),
            static fn(AclRules $rules): OperationRuleInterface => $rules->getOperationRules()[0],
        ];
        yield 'an attribute rule' => [
            AclRules::fromEmpty(attributes: [AttributeRule::allow($user)]),
            static fn(AclRules $rules): AttributeRule => $rules->getAttributeRules()[0],
        ];
        yield 'a control rule' => [
            AclRules::fromEmpty(controls: [ControlRule::allow($user)]),
            static fn(AclRules $rules): ControlRule => $rules->getControlRules()[0],
        ];
        yield 'an extended operation rule' => [
            AclRules::fromEmpty(extendedOps: [ExtendedOperationRule::allow(Subject::dn('2.5.4.3=user,dc=foo,dc=bar'))]),
            static fn(AclRules $rules): ExtendedOperationRule => $rules->getExtendedOperationRules()[0],
        ];
        yield 'a confidential rule' => [
            AclRules::fromEmpty(confidential: [ConfidentialAccessRule::allowAny($user)]),
            static fn(AclRules $rules): ConfidentialAccessRule => $rules->getConfidentialAccessRules()[0],
        ];
        yield 'a relocation rule' => [
            AclRules::fromEmpty(relocations: [RelocationRule::allow(Subject::dnSubtree('domainComponent=foo,dc=bar'))]),
            static fn(AclRules $rules): RelocationRule => $rules->getRelocationRules()[0],
        ];
        yield 'a filter rule' => [
            AclRules::fromEmpty(filters: [FilterAccessRule::allow($user)]),
            static fn(AclRules $rules): FilterAccessRule => $rules->getFilterAccessRules()[0],
        ];
    }

    /**
     * @param Closure(AclRules): (OperationRuleInterface|AttributeRule|ControlRule|RelocationRule) $rule
     */
    #[DataProvider('targetRuleProvider')]
    public function test_a_target_dn_naming_a_type_another_way_is_spelled_by_primary_names(
        AclRules $rules,
        Closure $rule,
    ): void {
        self::assertTrue($rule($this->subject->canonicalize($rules))->getTarget()->matches(
            new Dn('cn=entry,ou=people,dc=foo,dc=bar'),
        ));
    }

    /**
     * @return iterable<string, array{AclRules, Closure}>
     */
    public static function targetRuleProvider(): iterable
    {
        $anyone = Subject::anyone();
        $entry = Target::dn('commonName=entry,ou=people,dc=foo,dc=bar');

        yield 'an operation rule' => [
            AclRules::fromEmpty(operations: [OperationRule::allow(
                $anyone,
                $entry,
            )]),
            static fn(AclRules $rules): OperationRuleInterface => $rules->getOperationRules()[0],
        ];
        yield 'an attribute modify rule' => [
            AclRules::fromEmpty(operations: [AttributeModifyRule::allow(
                $anyone,
                $entry,
                'title',
            )]),
            static fn(AclRules $rules): OperationRuleInterface => $rules->getOperationRules()[0],
        ];
        yield 'an attribute rule' => [
            AclRules::fromEmpty(attributes: [AttributeRule::allow(
                $anyone,
                $entry,
            )]),
            static fn(AclRules $rules): AttributeRule => $rules->getAttributeRules()[0],
        ];
        yield 'a control rule' => [
            AclRules::fromEmpty(controls: [ControlRule::allow(
                $anyone,
                Target::dn('2.5.4.3=entry,ou=people,dc=foo,dc=bar'),
            )]),
            static fn(AclRules $rules): ControlRule => $rules->getControlRules()[0],
        ];
        yield 'a relocation rule' => [
            AclRules::fromEmpty(relocations: [RelocationRule::allow(
                $anyone,
                Target::subtree('organizationalUnitName=people,dc=foo,dc=bar'),
            )]),
            static fn(AclRules $rules): RelocationRule => $rules->getRelocationRules()[0],
        ];
    }

    public function test_a_subject_named_by_several_rules_is_spelled_to_one_shared_matcher(): void
    {
        $admins = Subject::group('commonName=admins,dc=foo,dc=bar');
        $rules = $this->subject->canonicalize(AclRules::fromEmpty(
            operations: [OperationRule::allow($admins)],
            relocations: [RelocationRule::allow($admins)],
        ));

        self::assertSame(
            $rules->getOperationRules()[0]->getSubject(),
            $rules->getRelocationRules()[0]->getSubject(),
        );
        self::assertSame(
            $rules->getOperationRules()[0]->getSubject(),
            $this->subject->subject($admins),
        );
        self::assertNotSame(
            $admins,
            $rules->getOperationRules()[0]->getSubject(),
        );
    }

    #[DataProvider('effectProvider')]
    public function test_a_rule_for_the_administrators_applies_to_every_stored_one(Effect $effect): void
    {
        $rules = $this->names(new AccessSettings(
            ['commonName=admin,dc=foo,dc=bar'],
            ['commonName=admins,dc=foo,dc=bar'],
        ))->canonicalize(AclRules::fromEmpty(extendedOps: [new ExtendedOperationRule(
            $effect,
            Subject::administrators(),
            [],
        )]));
        $administrators = $rules->getAdministrators();

        self::assertEquals(
            [
                Subject::dn('cn=admin,dc=foo,dc=bar'),
                Subject::group('cn=admins,dc=foo,dc=bar'),
            ],
            $administrators,
        );
        self::assertSame(
            [
                [$effect, $administrators[0]],
                [$effect, $administrators[1]],
            ],
            array_map(
                static fn(ExtendedOperationRule $rule): array => [$rule->getEffect(), $rule->getSubject()],
                $rules->getExtendedOperationRules(),
            ),
        );
    }

    /**
     * @return array<string, array{Effect}>
     */
    public static function effectProvider(): array
    {
        return [
            'an allow' => [Effect::Allow],
            'a deny' => [Effect::Deny],
        ];
    }

    public function test_a_rule_naming_an_account_itself_is_kept_beside_those_for_the_administrators(): void
    {
        $denied = Subject::dn('cn=other,dc=foo,dc=bar');
        $rules = $this->names(new AccessSettings(['cn=admin,dc=foo,dc=bar']))->canonicalize(
            BuiltInRules::all(SchemaResource::Core->load())->prepend(ExtendedOperationRule::deny($denied)),
        );

        self::assertEquals(
            [Effect::Deny, $denied],
            [
                $rules->getExtendedOperationRules()[0]->getEffect(),
                $rules->getExtendedOperationRules()[0]->getSubject(),
            ],
        );
    }

    public function test_rules_for_the_administrators_are_dropped_while_none_are_stored(): void
    {
        $rules = $this->subject->canonicalize(AclRules::fromEmpty(
            operations: [OperationRule::allow(Subject::administrators())],
            relocations: [RelocationRule::allow(Subject::administrators())],
        ));

        self::assertSame(
            [[], []],
            [$rules->getOperationRules(), $rules->getRelocationRules()],
        );
    }

    public function test_a_subject_using_primary_names_is_not_kept_alive_by_its_spelling(): void
    {
        $admins = Subject::group('cn=admins,dc=foo,dc=bar');
        $reference = WeakReference::create($admins);

        $this->subject->subject($admins);
        unset($admins);

        self::assertNull($reference->get());
    }

    public function test_a_rule_whose_DNs_use_primary_names_is_kept_as_given(): void
    {
        $rules = AclRules::fromEmpty(operations: [OperationRule::allow(
            Subject::group('cn=admins,dc=foo,dc=bar'),
            Target::subtree('ou=people,dc=foo,dc=bar'),
        )]);

        self::assertSame(
            $rules->getOperationRules(),
            $this->subject->canonicalize($rules)->getOperationRules(),
        );
    }

    private function names(AccessSettings $access = new AccessSettings()): AclRuleNames
    {
        $schema = SchemaResource::Core->load();

        return new AclRuleNames(
            $schema,
            new AttributeTypeSpelling($schema),
            $access,
        );
    }
}
