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

use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\ConfidentialAttributeAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\TestCase;

final class ConfidentialAttributeAccessControlTest extends TestCase
{
    private ConfidentialAttributeAccessControl $subject;

    protected function setUp(): void
    {
        $inner = new RuleBasedAccessControl(AclRules::fromEmpty(
            filters: [
                FilterAccessRule::deny(
                    Subject::anyone(),
                    'mail',
                )->named('no mail'),
            ],
        ));
        $this->subject = new ConfidentialAttributeAccessControl(
            $inner,
            new WithheldAttributePolicy($inner),
        );
    }

    public function test_the_rule_behind_a_right_comes_from_the_wrapped_policy(): void
    {
        self::assertSame(
            'no mail',
            $this->subject->ruleBehind(
                EntrylessRight::Filter,
                BindToken::fromDn('cn=user,dc=foo,dc=bar'),
                'mail',
            ),
        );
    }
}
