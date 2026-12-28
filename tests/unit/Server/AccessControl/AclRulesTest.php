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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use PHPUnit\Framework\TestCase;

final class AclRulesTest extends TestCase
{
    private OperationRule $present;

    private AclRules $subject;

    protected function setUp(): void
    {
        $this->present = OperationRule::allow(Subject::dn('cn=admin,dc=foo,dc=bar'));
        $this->subject = AclRules::fromEmpty(operations: [$this->present]);
    }

    public function test_prepend_files_rules_ahead_of_those_present_keeping_their_order(): void
    {
        $first = OperationRule::deny(Subject::anyone());
        $second = AttributeModifyRule::allow(
            Subject::self(),
            Target::any(),
            'title',
        );

        self::assertSame(
            [$first, $second, $this->present],
            $this->subject->prepend(
                $first,
                $second,
            )->getOperationRules(),
        );
    }

    public function test_prepend_files_rules_of_several_kinds_each_into_the_list_of_its_kind(): void
    {
        $operation = OperationRule::deny(Subject::anyone());
        $attribute = AttributeRule::deny(Subject::anyone());

        $rules = $this->subject->prepend(
            $attribute,
            $operation,
        );

        self::assertSame(
            [
                [$operation, $this->present],
                [$attribute],
            ],
            [
                $rules->getOperationRules(),
                $rules->getAttributeRules(),
            ],
        );
    }

    public function test_prepending_keeps_the_recorded_administrators(): void
    {
        $admin = Subject::dn('cn=admin,dc=foo,dc=bar');

        self::assertSame(
            [$admin],
            $this->subject
                ->replaceAdministrators($admin)
                ->prepend(OperationRule::deny(Subject::anyone()))
                ->getAdministrators(),
        );
    }

    public function test_a_rule_of_a_kind_no_list_holds_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->subject->prepend($this->createStub(AclRuleInterface::class));
    }
}
