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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Withheld;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\PrivilegedBypassAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldValueModifyGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class WithheldValueModifyGuardTest extends TestCase
{
    private const TARGET = 'cn=user,dc=foo,dc=bar';

    private WithheldValueModifyGuard $subject;

    private TokenInterface $other;

    protected function setUp(): void
    {
        // Core marks userPassword X-CONFIDENTIAL, so it is withheld; cn is not.
        $this->subject = new WithheldValueModifyGuard(new WithheldAttributePolicy(
            new RuleBasedAccessControl(AclRules::fromEmpty()),
            SchemaResource::Core->load(),
        ));
        $this->other = BindToken::fromDn('cn=admin,dc=foo,dc=bar');
    }

    public function test_it_refuses_a_value_add_of_a_withheld_attribute_on_another_entry(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->assertAllowed(
            Operations::modify(self::TARGET, Change::add('userPassword', '{SHA}guess')),
            $this->other,
        );
    }

    public function test_it_refuses_a_whole_attribute_delete_of_a_withheld_attribute_on_another_entry(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->assertAllowed(
            Operations::modify(self::TARGET, Change::delete('userPassword')),
            $this->other,
        );
    }

    #[DataProvider('withholdingRuleProvider')]
    public function test_a_refusal_names_the_rule_that_withholds_the_attribute(
        AclRules $rules,
        string $attribute,
        string $rule,
    ): void {
        $subject = new WithheldValueModifyGuard(new WithheldAttributePolicy(
            new RuleBasedAccessControl($rules),
            SchemaResource::Core->load(),
        ));

        try {
            $subject->assertAllowed(
                Operations::modify(
                    self::TARGET,
                    Change::add(
                        $attribute,
                        'guess',
                    ),
                ),
                $this->other,
            );
            self::fail('The modify should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                $rule,
                AccessDeniedException::ruleBehind($e),
            );
        }
    }

    /**
     * @return iterable<string, array{AclRules, string, string}>
     */
    public static function withholdingRuleProvider(): iterable
    {
        yield 'a confidential attribute no rule grants' => [
            AclRules::fromEmpty(),
            'userPassword',
            'built-in:no-rule',
        ];
        yield 'a confidential attribute a rule denies' => [
            AclRules::fromEmpty()->prepend(ConfidentialAccessRule::deny(
                Subject::anyone(),
                'userPassword',
            )->named('no passwords')),
            'userPassword',
            'no passwords',
        ];
        yield 'an attribute a rule keeps from filters' => [
            AclRules::fromEmpty()->prepend(FilterAccessRule::deny(
                Subject::anyone(),
                'description',
            )->named('no guessing')),
            'description',
            'no guessing',
        ];
    }

    public function test_it_allows_a_replace_of_a_withheld_attribute_on_another_entry(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAllowed(
            Operations::modify(self::TARGET, Change::replace('userPassword', '{SHA}new')),
            $this->other,
        );
    }

    public function test_it_allows_a_value_modify_of_a_readable_attribute_on_another_entry(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAllowed(
            Operations::modify(self::TARGET, Change::add('description', 'note')),
            $this->other,
        );
    }

    public function test_it_allows_a_value_modify_of_a_withheld_attribute_on_the_identitys_own_entry(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAllowed(
            Operations::modify(self::TARGET, Change::delete('userPassword', '{SHA}old')),
            BindToken::fromDn(self::TARGET),
        );
    }

    public function test_a_privileged_manager_is_not_restricted(): void
    {
        $this->expectNotToPerformAssertions();

        $guard = new WithheldValueModifyGuard(new WithheldAttributePolicy(
            new PrivilegedBypassAccessControl(new RuleBasedAccessControl(AclRules::fromEmpty())),
            SchemaResource::Core->load(),
        ));

        $guard->assertAllowed(
            Operations::modify(
                self::TARGET,
                Change::add(
                    'userPassword',
                    '{SHA}guess',
                ),
            ),
            ManagerToken::of(BindToken::fromDn(ConfigDn::Manager->value)),
        );
    }
}
