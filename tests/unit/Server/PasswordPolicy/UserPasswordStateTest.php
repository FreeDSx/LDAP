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
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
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

    public function test_is_superseded_by_an_authoritative_lock(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105080000Z')]));

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            lockout: new LockoutState(lockedAt: $this->at('20250105080100Z')),
        )));
    }

    public function test_is_superseded_by_an_authoritative_lock_at_its_newest_failure(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [
            $this->at('20250105080000Z'),
            $this->at('20250105080200Z'),
        ]));

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            lockout: new LockoutState(lockedAt: $this->at('20250105080200Z')),
        )));
    }

    public function test_is_not_superseded_by_an_authoritative_lock_that_lapsed_before_its_newest_failure(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(
            lockedAt: $this->at('20250105080200Z'),
            failureTimes: [
                $this->at('20250105080000Z'),
                $this->at('20250105080200Z'),
            ],
        ));

        self::assertFalse($local->isSupersededBy(
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105080100Z'))),
            new PasswordLockoutRules(duration: 60),
        ));
    }

    public function test_is_superseded_by_an_authoritative_lock_in_force_at_its_newest_failure(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [
            $this->at('20250105080000Z'),
            $this->at('20250105080130Z'),
        ]));

        self::assertTrue($local->isSupersededBy(
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105080100Z'))),
            new PasswordLockoutRules(duration: 60),
        ));
    }

    public function test_is_superseded_by_an_authoritative_lock_without_a_duration_whatever_its_age(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105090000Z')]));

        self::assertTrue($local->isSupersededBy(
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105080000Z'))),
            new PasswordLockoutRules(duration: 0),
        ));
    }

    public function test_local_lock_is_superseded_by_a_password_change(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(
                lockedAt: $this->at('20250105080000Z'),
                failureTimes: [$this->at('20250105080000Z')],
            ),
            expiration: new ExpirationState(changedAt: $this->at('20250101120000Z')),
        );

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(changedAt: $this->at('20250105090000Z')),
        )));
    }

    public function test_local_lock_is_superseded_by_a_reset_stamped_earlier_in_the_failures_second(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(
                lockedAt: $this->at('20250105080000Z'),
                failureTimes: [$this->at('20250105080000.500000Z')],
            ),
            expiration: new ExpirationState(changedAt: $this->at('20250101120000Z')),
        );

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(changedAt: $this->at('20250105080000.100000Z')),
        )));
    }

    public function test_local_lock_is_superseded_by_a_newer_success(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(
            lockedAt: $this->at('20250105080000Z'),
            failureTimes: [$this->at('20250105080000Z')],
        ));

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105090000Z')),
        )));
    }

    public function test_local_lock_is_superseded_by_an_unlock_after_its_failures(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(
            lockedAt: $this->at('20250105080000Z'),
            failureTimes: [$this->at('20250105080000Z')],
        ));

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            lockout: new LockoutState(unlockedAt: $this->at('20250105090000Z')),
        )));
    }

    public function test_local_failures_are_superseded_by_an_unlock_at_the_instant_of_the_newest(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(failureTimes: [$this->at('20250105080000.500000Z')]),
        );

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            lockout: new LockoutState(unlockedAt: $this->at('20250105080000.500000Z')),
        )));
    }

    public function test_a_failure_after_an_unlock_keeps_the_local_state(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [
            $this->at('20250105080000Z'),
            $this->at('20250105100000Z'),
        ]));

        self::assertFalse($local->isSupersededBy(new UserPasswordState(
            lockout: new LockoutState(unlockedAt: $this->at('20250105090000Z')),
        )));
    }

    public function test_a_local_lock_is_superseded_once_the_entry_holds_every_failure_after_an_unlock(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(
            lockedAt: $this->at('20250105100000Z'),
            failureTimes: [
                $this->at('20250105080000Z'),
                $this->at('20250105080100Z'),
                $this->at('20250105100000Z'),
            ],
        ));

        self::assertTrue($local->isSupersededBy(new UserPasswordState(lockout: new LockoutState(
            failureTimes: [$this->at('20250105100000Z')],
            unlockedAt: $this->at('20250105090000Z'),
        ))));
    }

    public function test_a_local_lock_without_failures_is_superseded_by_an_unlock_after_it(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105080000Z')));

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            lockout: new LockoutState(unlockedAt: $this->at('20250105090000Z')),
        )));
    }

    public function test_a_local_lock_without_failures_is_kept_over_an_unlock_before_it(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105090000Z')));

        self::assertFalse($local->isSupersededBy(new UserPasswordState(
            lockout: new LockoutState(unlockedAt: $this->at('20250105080000Z')),
        )));
    }

    public function test_local_lock_is_kept_while_the_entry_holds_the_same_password(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(
                lockedAt: $this->at('20250105080000Z'),
                failureTimes: [$this->at('20250105080000Z')],
            ),
            expiration: new ExpirationState(changedAt: $this->at('20250101120000Z')),
        );

        self::assertFalse($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(changedAt: $this->at('20250101120000Z')),
        )));
    }

    /**
     * @return iterable<string, array{?string, ?string, bool}>
     */
    public static function versionProvider(): iterable
    {
        yield 'the same instant' => [
            '20250105080000.250000Z',
            '20250105080000.250000Z',
            true,
        ];
        yield 'whole seconds against a zero fraction' => [
            '20250105080000Z',
            '20250105080000.000000Z',
            true,
        ];
        yield 'a microsecond apart' => [
            '20250105080000.250000Z',
            '20250105080000.250001Z',
            false,
        ];
        yield 'both absent' => [
            null,
            null,
            true,
        ];
        yield 'one absent' => [
            '20250105080000Z',
            null,
            false,
        ];
    }

    #[DataProvider('versionProvider')]
    public function test_two_password_versions_are_the_same_only_at_the_same_instant(
        ?string $version,
        ?string $other,
        bool $same,
    ): void {
        self::assertSame(
            $same,
            UserPasswordState::isSameVersion(
                $version === null ? null : $this->at($version),
                $other === null ? null : $this->at($other),
            ),
        );
    }

    public function test_sub_threshold_failures_are_kept_until_reset(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105080000Z')]));

        self::assertFalse($local->isSupersededBy(new UserPasswordState()));
    }

    public function test_sub_threshold_failures_are_superseded_by_a_newer_success(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105080000Z')]));

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105080100Z')),
        )));
    }

    public function test_a_success_predating_the_failure_does_not_supersede(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105080000Z')]));

        self::assertFalse($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105075900Z')),
        )));
    }

    public function test_failures_are_superseded_by_a_success_at_the_same_instant(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(failureTimes: [$this->at('20250105080000.500000Z')]),
        );

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.500000Z')),
        )));
    }

    public function test_a_success_a_microsecond_before_the_failure_does_not_supersede(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(failureTimes: [$this->at('20250105080000.500000Z')]),
        );

        self::assertFalse($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.499999Z')),
        )));
    }

    public function test_empty_local_state_is_always_superseded(): void
    {
        self::assertTrue((new UserPasswordState())->isSupersededBy(new UserPasswordState()));
    }

    public function test_a_grace_login_the_entry_lacks_keeps_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertFalse($local->isSupersededBy(new UserPasswordState()));
    }

    public function test_grace_logins_the_entry_holds_retire_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [
                $this->at('20250105070000Z'),
                $this->at('20250105080000.250000Z'),
            ]),
        )));
    }

    public function test_a_grace_login_in_the_second_of_one_the_entry_holds_keeps_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertFalse($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [
                $this->at('20250105080000.750000Z'),
            ]),
        )));
    }

    public function test_a_success_newer_than_the_entrys_keeps_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.250000Z')),
        );

        self::assertFalse($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.249999Z')),
        )));
    }

    public function test_a_success_the_entry_holds_retires_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.250000Z')),
        );

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.250000Z')),
        )));
    }

    public function test_owed_state_outlasts_a_lock_on_the_entry(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertFalse($local->isSupersededBy(new UserPasswordState(
            lockout: new LockoutState(lockedAt: $this->at('20250105080100Z')),
        )));
    }

    public function test_owed_state_is_retired_by_a_permanent_lock(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            lockout: new LockoutState(permanentlyLocked: true),
        )));
    }

    public function test_owed_state_is_retired_by_a_password_change(): void
    {
        $local = new UserPasswordState(expiration: new ExpirationState(
            changedAt: $this->at('20250101120000Z'),
            graceUseTimes: [$this->at('20250105080000.250000Z')],
            lastSuccess: $this->at('20250105080000.250000Z'),
        ));

        self::assertTrue($local->isSupersededBy(new UserPasswordState(
            expiration: new ExpirationState(changedAt: $this->at('20250105090000Z')),
        )));
    }

    public function test_union_times_keeps_one_of_each_instant(): void
    {
        self::assertEquals(
            [
                $this->at('20250105080000.250000Z'),
                $this->at('20250105080000.250001Z'),
                $this->at('20250105090000Z'),
            ],
            UserPasswordState::unionTimes(
                [
                    $this->at('20250105080000.250000Z'),
                    $this->at('20250105080000.250001Z'),
                ],
                [
                    $this->at('20250105080000.250000Z'),
                    $this->at('20250105090000Z'),
                ],
            ),
        );
    }

    public function test_times_without_keeps_the_instants_the_others_do_not_hold(): void
    {
        self::assertEquals(
            [
                $this->at('20250105080000.250001Z'),
            ],
            UserPasswordState::timesWithout(
                [
                    $this->at('20250105080000.250000Z'),
                    $this->at('20250105080000.250001Z'),
                ],
                [
                    $this->at('20250105080000.250000Z'),
                    $this->at('20250105090000Z'),
                ],
            ),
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

    private function at(string $generalizedTime): DateTimeImmutable
    {
        return GeneralizedTime::parse($generalizedTime);
    }
}
