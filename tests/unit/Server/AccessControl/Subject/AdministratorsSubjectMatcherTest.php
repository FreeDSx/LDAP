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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Subject;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\AdministratorsSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AdministratorsSubjectMatcherTest extends TestCase
{
    private const OID = '1.2.3.4';

    private AdministratorsSubjectMatcher $subject;

    protected function setUp(): void
    {
        $this->subject = new AdministratorsSubjectMatcher();
    }

    #[DataProvider('unreadRuleProvider')]
    public function test_a_rule_without_the_stored_administrators_can_deny_but_never_allow(
        Effect $effect,
        Effect $otherwise,
    ): void {
        $accessControl = new RuleBasedAccessControl(AclRules::fromEmpty(extendedOps: [
            new ExtendedOperationRule(
                $effect,
                $this->subject,
                [self::OID],
            ),
            new ExtendedOperationRule(
                $otherwise,
                Subject::anyone(),
                [self::OID],
            ),
        ]));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $accessControl->authorizeExtendedOperation(
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            self::OID,
        );
    }

    /**
     * @return array<string, array{Effect, Effect}>
     */
    public static function unreadRuleProvider(): array
    {
        return [
            'a deny applies ahead of an allow' => [
                Effect::Deny,
                Effect::Allow,
            ],
            'an allow is passed over for a deny' => [
                Effect::Allow,
                Effect::Deny,
            ],
        ];
    }
}
