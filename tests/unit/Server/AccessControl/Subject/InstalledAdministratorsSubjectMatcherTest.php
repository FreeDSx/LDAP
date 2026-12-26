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

use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\InstalledAdministratorsSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\TestCase;

final class InstalledAdministratorsSubjectMatcherTest extends TestCase
{
    private const ADMIN = 'cn=admin,dc=foo,dc=bar';

    private ReloadableAccessControl $accessControl;

    private SubjectMatcherInterface $unreadable;

    private InstalledAdministratorsSubjectMatcher $subject;

    protected function setUp(): void
    {
        $this->accessControl = new ReloadableAccessControl(new RuleBasedAccessControl(AclRules::fromEmpty()));
        $this->unreadable = $this->createStub(SubjectMatcherInterface::class);
        $this->unreadable
            ->method('matches')
            ->willThrowException(new SubjectEvaluationException('unread'));

        $this->subject = new InstalledAdministratorsSubjectMatcher($this->accessControl);
    }

    public function test_it_follows_the_administrators_of_the_policy_in_force(): void
    {
        $before = $this->isAdministrator();
        $this->install(Subject::dn(self::ADMIN));
        $named = $this->isAdministrator();
        $this->install(Subject::dn('cn=other,dc=foo,dc=bar'));

        self::assertSame(
            [false, true, false],
            [$before, $named, $this->isAdministrator()],
        );
    }

    public function test_an_administrator_matches_despite_a_group_that_cannot_be_read(): void
    {
        $this->install(
            $this->unreadable,
            Subject::dn(self::ADMIN),
        );

        self::assertTrue($this->isAdministrator());
    }

    public function test_it_is_undecided_when_only_a_group_that_cannot_be_read_could_match(): void
    {
        $this->install(
            $this->unreadable,
            Subject::dn('cn=other,dc=foo,dc=bar'),
        );

        $this->expectException(SubjectEvaluationException::class);

        $this->isAdministrator();
    }

    private function install(SubjectMatcherInterface ...$administrators): void
    {
        $this->accessControl->replace(new RuleBasedAccessControl(
            AclRules::fromEmpty()->replaceAdministrators(...$administrators),
        ));
    }

    private function isAdministrator(): bool
    {
        return $this->subject->matches(
            BindToken::fromDn(self::ADMIN),
            null,
        );
    }
}
