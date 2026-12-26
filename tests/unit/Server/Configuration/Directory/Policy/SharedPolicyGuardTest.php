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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Policy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\UnlockedRows;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\SharedPolicyGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class SharedPolicyGuardTest extends TestCase
{
    private const OTHER_DN = 'cn=other,' . ConfigDn::PasswordPolicies->value;

    private const ASSIGNED_DN = 'cn=assigned,' . ConfigDn::PasswordPolicies->value;

    private SharedPolicyGuard $subject;

    protected function setUp(): void
    {
        $storage = EntryFixture::inMemoryStorage(
            self::settings(ConfigDn::DefaultPasswordPolicy->value),
            PolicyEntry::build(
                ConfigDn::DefaultPasswordPolicy,
                PasswordPolicy::standard(),
            ),
            Entry::fromArray(
                'cn=user,dc=foo,dc=bar',
                [
                    'cn' => ['user'],
                    'freeDSxPasswordPolicy' => [self::ASSIGNED_DN],
                    'freeDSxPasswordPolicy;x-tag' => [self::OTHER_DN],
                ],
            ),
        );
        $this->subject = new SharedPolicyGuard(
            $storage,
            $storage,
            new UnlockedRows($storage),
        );
    }

    #[DataProvider('acceptedEntryProvider')]
    public function test_an_entry_that_names_no_missing_default_is_accepted(Entry $entry): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertNamesStored($entry);
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function acceptedEntryProvider(): iterable
    {
        yield 'settings naming a stored policy' => [self::settings(ConfigDn::DefaultPasswordPolicy->value)];
        yield 'settings naming none' => [self::settings()];
        yield 'an entry that is not the password settings' => [Entry::fromArray(
            'cn=user,dc=foo,dc=bar',
            [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY => [self::OTHER_DN]],
        )];
    }

    public function test_settings_naming_a_policy_that_is_not_stored_are_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertNamesStored(self::settings(self::OTHER_DN));
    }

    #[DataProvider('defaultSpellingProvider')]
    public function test_the_default_cannot_be_deleted_however_it_is_spelled(string $dn): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->assertDeletable(new Dn($dn));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function defaultSpellingProvider(): iterable
    {
        yield 'as stored' => [ConfigDn::DefaultPasswordPolicy->value];
        yield 'in another case' => ['CN=Default, CN=Password Policies, CN=Shared'];
    }

    public function test_an_assigned_policy_cannot_be_deleted_naming_the_attribute_to_change(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        $this->expectExceptionMessage('Reassign the entries whose freeDSxPasswordPolicy names it first.');

        $this->subject->assertDeletable(new Dn(self::ASSIGNED_DN));
    }

    #[DataProvider('deletableDnProvider')]
    public function test_an_entry_neither_the_default_nor_an_assignment_names_can_be_deleted(string $dn): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertDeletable(new Dn($dn));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function deletableDnProvider(): iterable
    {
        yield 'a policy only a tagged attribute names' => [self::OTHER_DN];
        yield 'an entry elsewhere' => ['cn=default,dc=foo,dc=bar'];
    }

    public function test_only_the_delete_of_a_shared_policy_locks_the_password_settings(): void
    {
        self::assertEquals(
            [
                [ConfigDn::Password->dn()->normalize()],
                [],
            ],
            [
                $this->subject->locksToDelete(new Dn(self::OTHER_DN)),
                $this->subject->locksToDelete(new Dn('cn=user,dc=foo,dc=bar')),
            ],
        );
    }

    private static function settings(string ...$default): Entry
    {
        return Entry::fromArray(
            ConfigDn::Password->value,
            [
                'cn' => ['password'],
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY => $default,
            ],
        );
    }
}
