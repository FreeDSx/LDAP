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

use FreeDSx\Ldap\Server\AccessControl\Subject\NonAdministratorSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\AccessControl\UndecidableSubjectMatcher;

final class NonAdministratorSubjectMatcherTest extends TestCase
{
    private const ADMIN = 'cn=admin,dc=foo,dc=bar';

    private NonAdministratorSubjectMatcher $subject;

    protected function setUp(): void
    {
        $this->subject = new NonAdministratorSubjectMatcher([
            new UndecidableSubjectMatcher(),
            Subject::dn(self::ADMIN),
        ]);
    }

    public function test_an_administrator_is_not_matched_even_when_another_cannot_be_decided(): void
    {
        self::assertFalse($this->subject->matches(
            BindToken::fromDn(self::ADMIN),
            null,
        ));
    }

    public function test_an_identity_that_may_be_an_administrator_is_matched(): void
    {
        self::assertTrue($this->subject->matches(
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            null,
        ));
    }

    public function test_an_anonymous_client_is_matched(): void
    {
        self::assertTrue($this->subject->matches(
            new AnonToken(),
            null,
        ));
    }
}
