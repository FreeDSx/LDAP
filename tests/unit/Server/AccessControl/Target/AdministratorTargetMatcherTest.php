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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\AccessControl\Subject\GroupSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\AdministratorTargetMatcher;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\AccessControl\UndecidableSubjectMatcher;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class AdministratorTargetMatcherTest extends TestCase
{
    use ServerContainerTrait;

    private const ALICE = 'cn=alice,dc=foo,dc=bar';

    private const ROOT = 'cn=root,dc=foo,dc=bar';

    private const ADMINS = 'cn=admins,dc=foo,dc=bar';

    private const OPERATORS = 'cn=operators,dc=foo,dc=bar';

    private const MISSING = 'cn=missing,dc=foo,dc=bar';

    private AdministratorTargetMatcher $subject;

    protected function setUp(): void
    {
        $backend = $this->backendFor(EntryFixture::inMemoryStorage(
            Entry::create(
                'dc=foo,dc=bar',
                ['objectClass' => ['domain'], 'dc' => ['foo']],
            ),
            Entry::create(
                self::ALICE,
                ['objectClass' => ['person'], 'cn' => ['alice'], 'sn' => ['alice']],
            ),
            Entry::create(
                self::OPERATORS,
                ['objectClass' => ['groupOfNames'], 'cn' => ['operators'], 'member' => [self::ALICE]],
            ),
            Entry::create(
                self::ADMINS,
                ['objectClass' => ['groupOfNames'], 'cn' => ['admins'], 'member' => [self::OPERATORS]],
            ),
        ));
        $missing = new GroupSubjectMatcher(self::MISSING);
        $missing->setBackend($backend);
        $admins = new GroupSubjectMatcher(self::ADMINS);
        $admins->setBackend($backend);

        $this->subject = new AdministratorTargetMatcher([
            Subject::dn(self::ROOT),
            $missing,
            $admins,
        ]);
    }

    #[DataProvider('entryProvider')]
    public function test_it_matches_the_administrators_and_their_groups_alone(
        string $dn,
        bool $isMatched,
    ): void {
        self::assertSame(
            $isMatched,
            $this->subject->matches(new Dn($dn)),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function entryProvider(): iterable
    {
        yield 'an administrator named by DN' => [
            self::ROOT,
            true,
        ];
        yield 'a group' => [
            self::ADMINS,
            true,
        ];
        yield 'a group nested in it' => [
            self::OPERATORS,
            true,
        ];
        yield 'a member of the nested group' => [
            self::ALICE,
            true,
        ];
        yield 'a group that does not exist' => [
            self::MISSING,
            true,
        ];
        yield 'any other entry' => [
            'cn=bob,dc=foo,dc=bar',
            false,
        ];
    }

    public function test_every_entry_matches_when_a_group_cannot_be_read(): void
    {
        $subject = new AdministratorTargetMatcher([new UndecidableSubjectMatcher()]);

        self::assertTrue($subject->matches(new Dn(self::ALICE)));
    }

    public function test_no_entry_matches_without_administrators(): void
    {
        $subject = new AdministratorTargetMatcher([]);

        self::assertFalse($subject->matches(new Dn(self::ROOT)));
    }
}
