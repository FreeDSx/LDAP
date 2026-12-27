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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\AnySubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use PHPUnit\Framework\TestCase;

final class OperationRuleTest extends TestCase
{
    public function test_allow_sets_effect_to_allow(): void
    {
        $rule = OperationRule::allow(new AnySubjectMatcher());

        self::assertSame(
            Effect::Allow,
            $rule->getEffect(),
        );
    }

    public function test_deny_sets_effect_to_deny(): void
    {
        $rule = OperationRule::deny(new AnySubjectMatcher());

        self::assertSame(
            Effect::Deny,
            $rule->getEffect(),
        );
    }

    public function test_empty_operations_list_when_none_specified(): void
    {
        $rule = OperationRule::allow(new AnySubjectMatcher());

        self::assertSame(
            [],
            $rule->getOperations(),
        );
    }

    public function test_operations_are_stored_when_provided(): void
    {
        $rule = OperationRule::allow(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            OperationType::Search,
            OperationType::Compare,
        );

        self::assertSame(
            [OperationType::Search, OperationType::Compare],
            $rule->getOperations(),
        );
    }

    public function test_password_modify_cannot_be_named(): void
    {
        $this->expectException(InvalidArgumentException::class);

        OperationRule::deny(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            OperationType::Modify,
            OperationType::PasswordModify,
        );
    }

    public function test_default_target_is_any_target_matcher(): void
    {
        $rule = OperationRule::allow(new AnySubjectMatcher());

        self::assertInstanceOf(
            AnyTargetMatcher::class,
            $rule->getTarget(),
        );
    }

    public function test_it_decides_only_the_operations_it_lists(): void
    {
        $rule = OperationRule::allow(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            OperationType::Search,
        );

        self::assertSame(
            [true, false],
            [
                $rule->decides(OperationType::Search),
                $rule->decides(OperationType::Modify),
            ],
        );
    }

    public function test_it_decides_every_operation_when_it_lists_none(): void
    {
        self::assertTrue(OperationRule::allow(new AnySubjectMatcher())->decides(OperationType::Delete));
    }

    public function test_it_covers_every_changed_attribute_when_it_decides_a_modify(): void
    {
        $rule = OperationRule::allow(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            OperationType::Modify,
        );

        self::assertSame(
            ['title', 'sn'],
            $rule->covering(['title', 'sn']),
        );
    }

    public function test_it_covers_no_attribute_when_it_does_not_decide_a_modify(): void
    {
        $rule = OperationRule::allow(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            OperationType::Search,
        );

        self::assertSame(
            [],
            $rule->covering(['title']),
        );
    }
}
