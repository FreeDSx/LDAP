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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Target;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\NonAdministratorTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\AccessControl\UndecidableSubjectMatcher;

final class NonAdministratorTargetMatcherTest extends TestCase
{
    private Dn $alice;

    private Dn $administrator;

    protected function setUp(): void
    {
        $this->alice = new Dn('cn=alice,ou=people,dc=foo,dc=bar');
        $this->administrator = new Dn('cn=root,ou=people,dc=foo,dc=bar');
    }

    public function test_it_matches_what_the_other_matcher_does_but_an_administrators_entry(): void
    {
        $subject = new NonAdministratorTargetMatcher(
            Target::subtree('ou=people,dc=foo,dc=bar'),
            [Subject::dn('cn=root,ou=people,dc=foo,dc=bar')],
        );

        self::assertTrue($subject->matches($this->alice));
        self::assertFalse($subject->matches($this->administrator));
        self::assertFalse($subject->matches(new Dn('cn=alice,ou=other,dc=foo,dc=bar')));
    }

    public function test_every_entry_the_other_matcher_does_is_matched_when_there_are_no_administrators(): void
    {
        $subject = new NonAdministratorTargetMatcher(
            Target::any(),
            [],
        );

        self::assertTrue($subject->matches($this->administrator));
    }

    public function test_nothing_is_matched_until_the_administrators_are_known(): void
    {
        $subject = new NonAdministratorTargetMatcher(Target::any());

        self::assertFalse($subject->matches($this->alice));
    }

    public function test_an_entry_that_may_be_an_administrators_is_not_matched(): void
    {
        $subject = new NonAdministratorTargetMatcher(
            Target::any(),
            [new UndecidableSubjectMatcher()],
        );

        self::assertFalse($subject->matches($this->alice));
    }
}
