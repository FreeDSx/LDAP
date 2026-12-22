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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy;

use DateTimeImmutable;
use DateTimeZone;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\PasswordPolicy\HistoryEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ChangeState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ValidityWindow;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class UserPasswordStateTest extends TestCase
{
    public function test_from_empty_entry_returns_defaults(): void
    {
        $state = UserPasswordState::fromEntry(Entry::fromArray('uid=alice,dc=example,dc=com'));

        self::assertNull($state->expiration->changedAt);
        self::assertNull($state->lockout->lockedAt);
        self::assertFalse($state->lockout->permanentlyLocked);
        self::assertSame(
            [],
            $state->lockout->failureTimes,
        );
        self::assertSame(
            [],
            $state->change->history,
        );
        self::assertSame(
            [],
            $state->expiration->graceUseTimes,
        );
        self::assertFalse($state->change->mustChange);
        self::assertNull($state->policySubentry);
        self::assertFalse($state->lockout->isLocked());
    }

    public function test_from_entry_decodes_all_state(): void
    {
        $entry = Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            [
                'pwdChangedTime' => '20250101120000Z',
                'pwdAccountLockedTime' => '20250105080000Z',
                'pwdFailureTime' => ['20250105075800Z', '20250105075900Z', '20250105080000Z'],
                'pwdHistory' => [
                    '20240101000000Z#1.3.6.1.4.1.1466.115.121.1.40#9#{SSHA}old',
                ],
                'pwdGraceUseTime' => ['20250102000000Z'],
                'pwdReset' => 'TRUE',
                'pwdPolicySubentry' => 'cn=default,ou=policies,dc=example,dc=com',
            ],
        );

        $state = UserPasswordState::fromEntry($entry);

        self::assertEquals(
            new DateTimeImmutable(
                '2025-01-01T12:00:00Z',
                new DateTimeZone('UTC'),
            ),
            $state->expiration->changedAt,
        );
        self::assertEquals(
            new DateTimeImmutable(
                '2025-01-05T08:00:00Z',
                new DateTimeZone('UTC'),
            ),
            $state->lockout->lockedAt,
        );
        self::assertFalse($state->lockout->permanentlyLocked);
        self::assertTrue($state->lockout->isLocked());
        self::assertCount(
            3,
            $state->lockout->failureTimes,
        );
        self::assertCount(
            1,
            $state->change->history,
        );
        self::assertSame(
            '{SSHA}old',
            $state->change->history[0]->data,
        );
        self::assertCount(
            1,
            $state->expiration->graceUseTimes,
        );
        self::assertTrue($state->change->mustChange);
        self::assertSame(
            'cn=default,ou=policies,dc=example,dc=com',
            $state->policySubentry?->toString(),
        );
    }

    public function test_from_entry_reads_the_creation_time(): void
    {
        $state = UserPasswordState::fromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['createTimestamp' => '20231201000000Z'],
        ));

        self::assertEquals(
            new DateTimeImmutable(
                '2023-12-01T00:00:00Z',
                new DateTimeZone('UTC'),
            ),
            $state->expiration->createdAt,
        );
    }

    public function test_an_unparseable_creation_time_counts_as_absent(): void
    {
        $state = UserPasswordState::fromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['createTimestamp' => 'garbage'],
        ));

        self::assertNull($state->expiration->createdAt);
    }

    public function test_the_creation_time_survives_a_later_success(): void
    {
        $state = UserPasswordState::fromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['createTimestamp' => '20231201000000Z'],
        ))->withLaterSuccess(new DateTimeImmutable('2025-01-04T00:00:00Z'));

        self::assertEquals(
            new DateTimeImmutable(
                '2023-12-01T00:00:00Z',
                new DateTimeZone('UTC'),
            ),
            $state->expiration->createdAt,
        );
    }

    public function test_its_attribute_list_holds_everything_a_state_is_read_from(): void
    {
        $entry = Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            [
                'cn' => 'alice',
                'pwdChangedTime' => '20250101120000.250000Z',
                'pwdAccountLockedTime' => '20250105080000Z',
                'pwdFailureTime' => ['20250105075800Z'],
                'pwdHistory' => ['20240101000000Z#1.3.6.1.4.1.1466.115.121.1.40#9#{SSHA}old'],
                'pwdGraceUseTime' => ['20250102000000Z'],
                'pwdReset' => 'TRUE',
                'pwdPolicySubentry' => 'cn=default,ou=policies,dc=example,dc=com',
                'pwdStartTime' => '20240101000000Z',
                'pwdEndTime' => '20300101000000Z',
                'pwdLastSuccess' => '20250104000000Z',
                'createTimestamp' => '20231201000000Z',
            ],
        );
        $projected = new Entry(
            $entry->getDn(),
            ...array_values(array_filter(
                $entry->getAttributes(),
                static fn(Attribute $attribute): bool => in_array(
                    $attribute->getName(),
                    UserPasswordState::ATTRIBUTES,
                    true,
                ),
            )),
        );

        self::assertEquals(
            UserPasswordState::fromEntry($entry),
            UserPasswordState::fromEntry($projected),
        );
    }

    public function test_permanent_lock_sentinel_is_recognized(): void
    {
        $entry = Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['pwdAccountLockedTime' => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
        );

        $state = UserPasswordState::fromEntry($entry);

        self::assertTrue($state->lockout->permanentlyLocked);
        self::assertTrue($state->lockout->isLocked());
        self::assertNull($state->lockout->lockedAt);
    }

    #[DataProvider('permanentLockSpellingProvider')]
    public function test_every_spelling_of_the_permanent_lock_is_recognized(string $value): void
    {
        $state = UserPasswordState::fromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['pwdAccountLockedTime' => $value],
        ));

        self::assertTrue($state->lockout->permanentlyLocked);
        self::assertNull($state->lockout->lockedAt);
    }

    public function test_a_permanent_lock_beside_a_lock_time_still_disables_the_account(): void
    {
        $state = UserPasswordState::fromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            [
                'pwdAccountLockedTime' => [
                    '20250105080000Z',
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ],
            ],
        ));

        self::assertTrue($state->lockout->permanentlyLocked);
    }

    #[DataProvider('taggedStateProvider')]
    public function test_a_tagged_state_attribute_is_not_read(
        string $attribute,
        string ...$values,
    ): void {
        $state = UserPasswordState::fromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            [$attribute . ';x-tag' => $values],
        ));

        self::assertEquals(
            new UserPasswordState(),
            $state,
        );
    }

    /**
     * @return iterable<string, list<string>>
     */
    public static function taggedStateProvider(): iterable
    {
        yield 'a lock time' => [
            'pwdAccountLockedTime',
            '20250105080000Z',
        ];
        yield 'the permanent lock' => [
            'pwdAccountLockedTime',
            PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
        ];
        yield 'the unlock time' => [
            'pwdAccountUnlockedTime',
            '20250105090000Z',
        ];
        yield 'failures' => [
            'pwdFailureTime',
            '20250105075800Z',
            '20250105075900Z',
        ];
        yield 'the change time' => [
            'pwdChangedTime',
            '20250101120000Z',
        ];
        yield 'grace logins' => [
            'pwdGraceUseTime',
            '20250102000000Z',
        ];
        yield 'the reset flag' => [
            'pwdReset',
            'TRUE',
        ];
        yield 'a history value' => [
            'pwdHistory',
            '20240101000000Z#1.3.6.1.4.1.1466.115.121.1.40#9#{SSHA}old',
        ];
        yield 'an undecodable history value' => [
            'pwdHistory',
            'not-a-history-value',
        ];
        yield 'the policy subentry' => [
            'pwdPolicySubentry',
            'cn=default,ou=policies,dc=example,dc=com',
        ];
        yield 'the start time' => [
            'pwdStartTime',
            '20300101000000Z',
        ];
        yield 'the end time' => [
            'pwdEndTime',
            '20200101000000Z',
        ];
        yield 'the last success' => [
            'pwdLastSuccess',
            '20250104000000Z',
        ];
    }

    public function test_the_lock_values_are_kept_as_stored(): void
    {
        $state = UserPasswordState::fromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['pwdAccountLockedTime' => '20250105080000.5Z'],
        ));

        self::assertSame(
            ['20250105080000.5Z'],
            $state->lockout->lockValues,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function permanentLockSpellingProvider(): iterable
    {
        yield 'with seconds' => ['00000101000000Z'];
        yield 'with a fraction' => ['000001010000.0Z'];
        yield 'with a zero offset' => ['000001010000+0000'];
    }

    public function test_from_entry_rejects_invalid_generalized_time(): void
    {
        $entry = Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['pwdChangedTime' => 'not-a-time'],
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OTHER);

        UserPasswordState::fromEntry($entry);
    }

    public function test_from_entry_rejects_invalid_boolean(): void
    {
        $entry = Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['pwdReset' => 'maybe'],
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OTHER);

        UserPasswordState::fromEntry($entry);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function unreadableValueProvider(): array
    {
        return [
            'time' => [
                'pwdChangedTime',
                'secret-looking-time',
                'Entry "uid=alice,dc=example,dc=com" has a non-GeneralizedTime value for pwdChangedTime.',
            ],
            'boolean' => [
                'pwdReset',
                'secret-looking-flag',
                'Entry "uid=alice,dc=example,dc=com" has a non-boolean value for pwdReset.',
            ],
        ];
    }

    #[DataProvider('unreadableValueProvider')]
    public function test_an_unreadable_value_is_named_by_its_attribute_without_the_value(
        string $attribute,
        string $value,
        string $expected,
    ): void {
        $refusal = null;

        try {
            UserPasswordState::fromEntry(Entry::fromArray(
                'uid=alice,dc=example,dc=com',
                [$attribute => $value],
            ));
        } catch (OperationException $e) {
            $refusal = $e;
        }

        self::assertSame(
            $expected,
            $refusal?->getPrevious()?->getMessage(),
        );
    }

    public function test_from_entry_leaves_out_history_values_it_cannot_decode(): void
    {
        $entry = Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            [
                'pwdHistory' => [
                    '20240101000000Z#1.3.6.1.4.1.1466.115.121.1.40#9#{SSHA}old',
                    'not-a-history-value',
                    '20240101000000.919Z#1.3.6.1.4.1.1466.115.121.1.40#{SSHA}three-fields',
                ],
            ],
        );

        $state = UserPasswordState::fromEntry($entry);

        self::assertSame(
            ['{SSHA}old'],
            array_map(
                static fn(HistoryEntry $entry): string => $entry->data,
                $state->change->history,
            ),
        );
        self::assertSame(
            2,
            $state->change->unreadableHistoryValues,
        );
    }

    public function test_from_entry_reads_the_time_the_account_was_unlocked(): void
    {
        $entry = Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['pwdAccountUnlockedTime' => '20250105080000.250000Z'],
        );

        self::assertEquals(
            $this->at('20250105080000.250000Z'),
            UserPasswordState::fromEntry($entry)->lockout->unlockedAt,
        );
    }

    public function test_from_entry_accepts_non_canonical_generalized_time(): void
    {
        $entry = Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            ['pwdChangedTime' => '20250101120000+0530'],
        );

        $state = UserPasswordState::fromEntry($entry);

        self::assertSame(
            '2025-01-01T06:30:00+00:00',
            $state->expiration->changedAt?->format('c'),
        );
    }

    public function test_a_state_without_its_last_success_keeps_everything_else(): void
    {
        $fields = [
            'lockout' => new LockoutState(
                lockedAt: $this->at('20250105080000.000002Z'),
                permanentlyLocked: true,
                failureTimes: [$this->at('20250105080000.000003Z')],
            ),
            'change' => new ChangeState(
                history: [HistoryEntry::forStoredPassword(
                    $this->at('20250105080000.000004Z'),
                    '{SSHA}stored',
                )],
                mustChange: true,
            ),
            'validity' => new ValidityWindow(
                startTime: $this->at('20250105080000.000006Z'),
                endTime: $this->at('20250105080000.000007Z'),
            ),
            'policySubentry' => new Dn('cn=policy,dc=example,dc=com'),
        ];
        $changedAt = $this->at('20250105080000.000001Z');
        $graceUseTimes = [$this->at('20250105080000.000005Z')];

        self::assertEquals(
            new UserPasswordState(
                ...$fields,
                expiration: new ExpirationState(
                    changedAt: $changedAt,
                    graceUseTimes: $graceUseTimes,
                ),
            ),
            (new UserPasswordState(
                ...$fields,
                expiration: new ExpirationState(
                    changedAt: $changedAt,
                    graceUseTimes: $graceUseTimes,
                    lastSuccess: $this->at('20250105080000.000008Z'),
                ),
            ))->withoutLastSuccess(),
        );
    }

    public function test_its_own_state_holds_the_disable_and_the_validity_window_alone(): void
    {
        $state = UserPasswordState::ownStateFromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            [
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                PasswordPolicyOid::NAME_PWD_START_TIME => '20250101000000Z',
                PasswordPolicyOid::NAME_PWD_END_TIME => '20260101000000Z',
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME => '20250105080000Z',
                PasswordPolicyOid::NAME_PWD_RESET => 'TRUE',
            ],
        ));

        self::assertTrue($state->lockout->permanentlyLocked);
        self::assertEquals(
            new ValidityWindow(
                startTime: $this->at('20250101000000Z'),
                endTime: $this->at('20260101000000Z'),
            ),
            $state->validity,
        );
        self::assertSame(
            [],
            $state->lockout->failureTimes,
        );
        self::assertFalse($state->change->mustChange);
    }

    public function test_its_own_state_reads_the_untagged_lock_beside_a_tagged_one(): void
    {
        $state = UserPasswordState::ownStateFromEntry(new Entry(
            'uid=alice,dc=example,dc=com',
            new Attribute(
                'pwdAccountLockedTime;x-a',
                '20200101000000Z',
            ),
            new Attribute(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));

        self::assertTrue($state->lockout->permanentlyLocked);
    }

    public function test_its_own_state_ignores_an_unreadable_value_outside_it(): void
    {
        $this->expectNotToPerformAssertions();

        UserPasswordState::ownStateFromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME => 'not-a-time'],
        ));
    }

    public function test_its_own_state_refuses_an_unreadable_validity_time(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OTHER);

        UserPasswordState::ownStateFromEntry(Entry::fromArray(
            'uid=alice,dc=example,dc=com',
            [PasswordPolicyOid::NAME_PWD_END_TIME => 'not-a-time'],
        ));
    }

    private function at(string $generalizedTime): DateTimeImmutable
    {
        return GeneralizedTime::parse($generalizedTime);
    }
}
