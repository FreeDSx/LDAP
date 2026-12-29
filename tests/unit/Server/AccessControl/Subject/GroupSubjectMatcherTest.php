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

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\MissingGroupException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\AccessControl\Subject\GroupSubjectMatcher;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class GroupSubjectMatcherTest extends TestCase
{
    use ServerContainerTrait;

    private ReadBackendInterface&MockObject $mockBackend;

    private Dn $targetDn;

    private AttributeTypeSpelling $spelling;

    protected function setUp(): void
    {
        $this->mockBackend = $this->createMock(ReadBackendInterface::class);
        $this->targetDn = new Dn('dc=foo,dc=bar');
        $this->spelling = new AttributeTypeSpelling(SchemaResource::Core->load());

        // Membership is stood in for by the real comparison against the read group's own values.
        $comparing = $this->backendFor(EntryFixture::inMemoryStorage());

        $this->mockBackend
            ->method('isGroupMember')
            ->willReturnCallback(static fn(
                Dn $member,
                Entry $group,
                string $memberAttribute,
            ): bool => $comparing->compare(
                $group,
                Filters::equal(
                    $memberAttribute,
                    $member->toString(),
                ),
            ));
    }

    public function test_it_should_decide_a_member_once_per_cache_lifetime(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend
            ->method('get')
            ->willReturn(Entry::create('cn=admins,dc=foo,dc=bar'));
        $backend
            ->expects(self::once())
            ->method('isGroupMember')
            ->willReturn(true);

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($backend);
        $token = BindToken::fromDn('cn=admin,dc=foo,dc=bar');

        for ($check = 0; $check < 3; $check++) {
            $subject->matches(
                $token,
                $this->targetDn,
            );
        }
    }

    public function test_it_should_match_a_member_of_a_group_nested_in_the_group(): void
    {
        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->backendFor(EntryFixture::inMemoryStorage(
            Entry::create(
                'dc=foo,dc=bar',
                ['objectClass' => ['domain'], 'dc' => ['foo']],
            ),
            Entry::create(
                'cn=admin,dc=foo,dc=bar',
                ['objectClass' => ['person'], 'cn' => ['admin'], 'sn' => ['admin']],
            ),
            Entry::create(
                'cn=db-admins,dc=foo,dc=bar',
                ['objectClass' => ['groupOfNames'], 'cn' => ['db-admins'], 'member' => ['cn=admin,dc=foo,dc=bar']],
            ),
            Entry::create(
                'cn=admins,dc=foo,dc=bar',
                ['objectClass' => ['groupOfNames'], 'cn' => ['admins'], 'member' => ['cn=db-admins,dc=foo,dc=bar']],
            ),
        )));

        self::assertTrue($subject->matches(
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            $this->targetDn,
        ));
    }

    #[DataProvider('otherSpellingProvider')]
    public function test_a_group_naming_a_type_another_way_is_read_once_spelled_by_primary_names(
        string $groupDn,
        string $memberAttribute,
    ): void {
        $group = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            [$memberAttribute => ['cn=admin,dc=foo,dc=bar']],
        );
        $this->mockBackend
            ->method('get')
            ->willReturnCallback(static fn(Dn $dn): ?Entry => $dn->normalizedString() === 'cn=admins,dc=foo,dc=bar'
                ? $group
                : null);

        $subject = (new GroupSubjectMatcher(
            $groupDn,
            $memberAttribute,
        ))->spelledBy($this->spelling);
        $subject->setBackend($this->mockBackend);

        self::assertTrue($subject->matches(
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            $this->targetDn,
        ));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function otherSpellingProvider(): iterable
    {
        yield 'an alias' => ['commonName=admins,dc=foo,dc=bar', 'member'];
        yield 'an OID' => ['2.5.4.3=admins,dc=foo,dc=bar', 'member'];
        yield 'an alias, with another member attribute' => ['commonName=admins,dc=foo,dc=bar', 'uniqueMember'];
    }

    public function test_a_group_spelled_by_primary_names_keeps_the_same_matcher(): void
    {
        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');

        self::assertSame(
            $subject,
            $subject->spelledBy($this->spelling),
        );
    }

    #[DataProvider('otherMemberAttributeProvider')]
    public function test_a_member_attribute_named_by_its_oid_is_read_once_spelled_by_its_primary_name(
        string $memberAttribute,
        string $primaryName,
    ): void {
        $this->mockBackend
            ->method('get')
            ->willReturnCallback(static fn(
                Dn $dn,
                EntryProjection $projection,
            ): ?Entry => isset($projection->allowed()[strtolower($primaryName)])
                ? Entry::create(
                    'cn=admins,dc=foo,dc=bar',
                    [$primaryName => ['cn=admin,dc=foo,dc=bar']],
                )
                : null);

        $subject = (new GroupSubjectMatcher(
            'cn=admins,dc=foo,dc=bar',
            $memberAttribute,
        ))->spelledBy($this->spelling);
        $subject->setBackend($this->mockBackend);

        self::assertTrue($subject->matches(
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            $this->targetDn,
        ));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function otherMemberAttributeProvider(): iterable
    {
        yield 'member' => ['2.5.4.31', 'member'];
        yield 'uniqueMember' => ['2.5.4.50', 'uniqueMember'];
    }

    public function test_it_names_its_group_and_member_attribute_as_spelled(): void
    {
        $subject = (new GroupSubjectMatcher(
            'cn=admins,dc=foo,dc=bar',
            '2.5.4.50',
        ))->spelledBy($this->spelling);

        self::assertSame(
            ['cn=admins,dc=foo,dc=bar', 'uniqueMember'],
            [$subject->groupDn()->toString(), $subject->memberAttribute()],
        );
    }

    public function test_a_respelled_group_keeps_its_cache_lifetime_and_clock(): void
    {
        $clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $this->mockBackend
            ->expects(self::exactly(2))
            ->method('get')
            ->willReturn(Entry::create(
                'cn=admins,dc=foo,dc=bar',
                ['member' => ['cn=admin,dc=foo,dc=bar']],
            ));

        $subject = (new GroupSubjectMatcher(
            'commonName=admins,dc=foo,dc=bar',
            'member',
            60,
            $clock,
        ))->spelledBy($this->spelling);
        $subject->setBackend($this->mockBackend);
        $token = BindToken::fromDn('cn=admin,dc=foo,dc=bar');

        $subject->matches(
            $token,
            $this->targetDn,
        );
        $clock->setTo(new DateTimeImmutable('2026-01-01 00:00:30'));
        $subject->matches(
            $token,
            $this->targetDn,
        );
        $clock->setTo(new DateTimeImmutable('2026-01-01 00:01:00'));
        $subject->matches(
            $token,
            $this->targetDn,
        );
    }

    public function test_it_should_match_when_bound_dn_is_a_group_member(): void
    {
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['member' => ['cn=admin,dc=foo,dc=bar', 'cn=other,dc=foo,dc=bar']],
        );

        $this->mockBackend
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        self::assertTrue($subject->matches(
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            $this->targetDn,
        ));
    }

    public function test_it_should_match_case_insensitively(): void
    {
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['member' => ['CN=Admin,DC=foo,DC=bar']],
        );

        $this->mockBackend
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        self::assertTrue($subject->matches(
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            $this->targetDn,
        ));
    }

    public function test_it_should_not_match_when_bound_dn_is_not_a_member(): void
    {
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['member' => ['cn=other,dc=foo,dc=bar']],
        );

        $this->mockBackend
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        self::assertFalse($subject->matches(
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            $this->targetDn,
        ));
    }

    public function test_it_should_report_a_group_that_does_not_exist(): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn(null);

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        $this->expectException(MissingGroupException::class);

        $subject->matches(
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            $this->targetDn,
        );
    }

    public function test_it_should_report_it_cannot_decide_when_backend_is_not_set(): void
    {
        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');

        $this->expectException(SubjectEvaluationException::class);

        $subject->matches(
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            $this->targetDn,
        );
    }

    public function test_it_should_not_match_when_the_group_has_no_members(): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn(new Entry(new Dn('cn=admins,dc=foo,dc=bar')));

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        self::assertFalse($subject->matches(
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            $this->targetDn,
        ));
    }

    public function test_it_should_not_match_for_anonymous_token(): void
    {
        $this->mockBackend
            ->expects(self::never())
            ->method('get');

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        self::assertFalse($subject->matches(
            new AnonToken(),
            $this->targetDn,
        ));
    }

    public function test_it_should_not_match_for_anonymous_token_even_with_matching_dn(): void
    {
        $this->mockBackend
            ->expects(self::never())
            ->method('get');

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        self::assertFalse($subject->matches(
            new AnonToken('cn=admin,dc=foo,dc=bar'),
            $this->targetDn,
        ));
    }

    public function test_it_should_use_custom_member_attribute(): void
    {
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['uniqueMember' => ['cn=admin,dc=foo,dc=bar']],
        );

        $this->mockBackend
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher(
            'cn=admins,dc=foo,dc=bar',
            'uniqueMember',
        );
        $subject->setBackend($this->mockBackend);

        self::assertTrue($subject->matches(
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            $this->targetDn,
        ));
    }

    public function test_it_should_fetch_group_entry_only_once_across_multiple_calls(): void
    {
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['member' => ['cn=admin,dc=foo,dc=bar']],
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        $token = BindToken::fromDn(
            'cn=admin,dc=foo,dc=bar',
        );

        $subject->matches(
            $token,
            $this->targetDn,
        );
        $subject->matches(
            $token,
            $this->targetDn,
        );
        $subject->matches(
            $token,
            $this->targetDn,
        );
    }

    public function test_it_should_not_fetch_group_entry_for_anonymous_token(): void
    {
        $this->mockBackend
            ->expects(self::never())
            ->method('get');

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        $subject->matches(
            new AnonToken(),
            $this->targetDn,
        );
    }

    public function test_it_should_share_one_read_across_separate_tokens(): void
    {
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['member' => ['cn=admin,dc=foo,dc=bar']],
        );

        $this->mockBackend
            ->expects(self::once())
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        $subject->matches(
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            $this->targetDn,
        );
        $subject->matches(
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
            $this->targetDn,
        );
    }

    public function test_it_should_re_read_the_group_once_the_cache_lifetime_passes(): void
    {
        $clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $this->mockBackend
            ->expects(self::exactly(2))
            ->method('get')
            ->willReturn(Entry::create(
                'cn=admins,dc=foo,dc=bar',
                ['member' => ['cn=admin,dc=foo,dc=bar']],
            ));

        $subject = new GroupSubjectMatcher(
            'cn=admins,dc=foo,dc=bar',
            'member',
            5,
            $clock,
        );
        $subject->setBackend($this->mockBackend);
        $token = BindToken::fromDn('cn=admin,dc=foo,dc=bar');

        $subject->matches($token, $this->targetDn);
        $clock->setTo(new DateTimeImmutable('2026-01-01 00:00:04'));
        $subject->matches($token, $this->targetDn);
        $clock->setTo(new DateTimeImmutable('2026-01-01 00:00:05'));
        $subject->matches($token, $this->targetDn);
    }

    public function test_a_removed_member_stops_matching_once_the_cache_lifetime_passes(): void
    {
        $clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $this->mockBackend
            ->method('get')
            ->willReturnOnConsecutiveCalls(
                Entry::create(
                    'cn=admins,dc=foo,dc=bar',
                    ['member' => ['cn=admin,dc=foo,dc=bar']],
                ),
                Entry::create(
                    'cn=admins,dc=foo,dc=bar',
                    ['member' => []],
                ),
            );

        $subject = new GroupSubjectMatcher(
            'cn=admins,dc=foo,dc=bar',
            'member',
            5,
            $clock,
        );
        $subject->setBackend($this->mockBackend);
        $token = BindToken::fromDn('cn=admin,dc=foo,dc=bar');

        self::assertTrue($subject->matches($token, $this->targetDn));

        $clock->setTo(new DateTimeImmutable('2026-01-01 00:00:05'));

        self::assertFalse($subject->matches($token, $this->targetDn));
    }

    public function test_it_should_read_every_time_when_the_cache_lifetime_is_zero(): void
    {
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['member' => ['cn=admin,dc=foo,dc=bar']],
        );

        $this->mockBackend
            ->expects(self::exactly(3))
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher(
            'cn=admins,dc=foo,dc=bar',
            'member',
            0,
        );
        $subject->setBackend($this->mockBackend);

        $token = BindToken::fromDn(
            'cn=admin,dc=foo,dc=bar',
        );

        $subject->matches($token, $this->targetDn);
        $subject->matches($token, $this->targetDn);
        $subject->matches($token, $this->targetDn);
    }

    public function test_it_should_match_when_member_dn_has_surrounding_whitespace(): void
    {
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['member' => ['CN=Admin, DC=foo, DC=bar']],
        );

        $this->mockBackend
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        self::assertTrue($subject->matches(
            BindToken::fromDn(
                'cn=admin,dc=foo,dc=bar',
            ),
            $this->targetDn,
        ));
    }

    public function test_it_should_not_match_when_dn_is_different_after_normalization(): void
    {
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['member' => ['cn=other,dc=foo,dc=bar']],
        );

        $this->mockBackend
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher('cn=admins,dc=foo,dc=bar');
        $subject->setBackend($this->mockBackend);

        self::assertFalse($subject->matches(
            BindToken::fromDn(
                'cn=admin, dc=foo, dc=bar',
            ),
            $this->targetDn,
        ));
    }

    public function test_it_should_read_once_per_lifetime_regardless_of_how_many_tokens_ask(): void
    {
        $clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $groupEntry = Entry::create(
            'cn=admins,dc=foo,dc=bar',
            ['member' => ['cn=admin,dc=foo,dc=bar']],
        );

        $this->mockBackend
            ->expects(self::exactly(2))
            ->method('get')
            ->willReturn($groupEntry);

        $subject = new GroupSubjectMatcher(
            'cn=admins,dc=foo,dc=bar',
            'member',
            5,
            $clock,
        );
        $subject->setBackend($this->mockBackend);

        foreach (range(1, 5) as $ignored) {
            $subject->matches(
                BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
                $this->targetDn,
            );
        }

        $clock->setTo(new DateTimeImmutable('2026-01-01 00:00:06'));

        foreach (range(1, 5) as $ignored) {
            $subject->matches(
                BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
                $this->targetDn,
            );
        }
    }
}
