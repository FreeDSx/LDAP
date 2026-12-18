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

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Subject\AnySubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use PHPUnit\Framework\TestCase;

final class AttributeModifyRuleTest extends TestCase
{
    public function test_attribute_names_are_normalized(): void
    {
        $rule = AttributeModifyRule::deny(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            'userPassword;x-tag',
            'CN',
        );

        self::assertSame(
            ['userpassword', 'cn'],
            $rule->getAttributes(),
        );
        self::assertSame(
            Effect::Deny,
            $rule->getEffect(),
        );
    }

    public function test_it_decides_no_whole_operation(): void
    {
        $rule = AttributeModifyRule::allow(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            'title',
        );

        self::assertFalse($rule->decides(OperationType::Modify));
    }

    public function test_it_covers_only_the_changed_attributes_it_names(): void
    {
        $rule = AttributeModifyRule::allow(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            'title',
            'description',
        );

        self::assertSame(
            ['title'],
            $rule->covering(['sn', 'title']),
        );
    }
}
