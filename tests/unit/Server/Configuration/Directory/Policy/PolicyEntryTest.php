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
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PolicyEntryTest extends TestCase
{
    #[DataProvider('policyProvider')]
    public function test_a_policy_is_the_same_once_stored_and_read_back(PasswordPolicy $policy): void
    {
        self::assertEquals(
            $policy,
            PolicyEntry::read(PolicyEntry::build(
                ConfigDn::DefaultPasswordPolicy,
                $policy,
            )),
        );
    }

    /**
     * @return iterable<string, array{PasswordPolicy}>
     */
    public static function policyProvider(): iterable
    {
        yield 'one specifying nothing' => [new PasswordPolicy()];
        yield 'the standard one' => [PasswordPolicy::standard()];
        yield 'one specifying everything' => [new PasswordPolicy(
            quality: new PasswordQualityRules(
                minLength: 9,
                maxLength: 90,
                inHistory: 4,
                checkQuality: 2,
            ),
            change: new PasswordChangeRules(
                minAge: 60,
                mustChange: true,
                allowUserChange: false,
                safeModify: true,
            ),
            expiration: new PasswordExpirationRules(
                maxAge: 86400,
                expireWarning: 3600,
                graceAuthnLimit: 3,
                graceExpiry: 7200,
                maxIdle: 172800,
            ),
            lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 20,
                failureCountInterval: 600,
                maxRecordedFailure: 25,
                minDelay: 1,
                maxDelay: 8,
            ),
            storageScheme: PasswordStorageScheme::Bcrypt,
        )];
    }

    #[DataProvider('storageSchemeProvider')]
    public function test_every_storage_scheme_is_stored_under_a_name_a_policy_accepts(PasswordStorageScheme $scheme): void
    {
        $policy = PolicyEntry::read(PolicyEntry::build(
            ConfigDn::DefaultPasswordPolicy,
            new PasswordPolicy(storageScheme: $scheme),
        ));

        self::assertSame(
            $scheme,
            $policy->storageScheme,
        );
    }

    /**
     * @return iterable<string, array{PasswordStorageScheme}>
     */
    public static function storageSchemeProvider(): iterable
    {
        foreach (PasswordStorageScheme::cases() as $scheme) {
            yield $scheme->name => [$scheme];
        }
    }

    public function test_a_value_the_policy_does_not_specify_is_left_off_the_entry(): void
    {
        self::assertSame(
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'pwdPolicy'],
                'cn' => ['default'],
                'pwdAttribute' => ['userPassword'],
                'pwdMinLength' => ['12'],
                'pwdCheckQuality' => ['1'],
                'pwdLockout' => ['FALSE'],
                'pwdMinDelay' => ['2'],
                'pwdMaxDelay' => ['2'],
            ],
            PolicyEntry::build(
                ConfigDn::DefaultPasswordPolicy,
                PasswordPolicy::standard(),
            )->toArray(),
        );
    }

    #[DataProvider('unreadableEntryProvider')]
    public function test_an_entry_no_bind_could_be_held_to_is_not_read(
        Entry $entry,
        string $reason,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($reason);

        PolicyEntry::read($entry);
    }

    /**
     * @return iterable<string, array{Entry, string}>
     */
    public static function unreadableEntryProvider(): iterable
    {
        $policy = static fn(): Entry => PolicyEntry::build(
            ConfigDn::DefaultPasswordPolicy,
            PasswordPolicy::standard(),
        );

        yield 'without the policy object class' => [
            $policy()->remove(
                'objectClass',
                'pwdPolicy',
            ),
            'pwdPolicy',
        ];
        yield 'without its password attribute' => [
            $policy()->reset('pwdAttribute'),
            'pwdAttribute',
        ];
        yield 'with an unknown storage scheme' => [
            $policy()->set(
                'pwdStorageScheme',
                'rot13',
            ),
            'pwdStorageScheme',
        ];
    }

    #[DataProvider('sharedDnProvider')]
    public function test_only_an_entry_directly_beneath_the_container_is_a_shared_policy(
        string $dn,
        bool $isShared,
    ): void {
        self::assertSame(
            $isShared,
            PolicyEntry::isShared(new Dn($dn)),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function sharedDnProvider(): iterable
    {
        $container = ConfigDn::PasswordPolicies->value;

        yield 'beneath it' => [
            'cn=staff,' . $container,
            true,
        ];
        yield 'beneath it in another case' => [
            'CN=Staff,CN=Password Policies,CN=Shared',
            true,
        ];
        yield 'the container' => [
            $container,
            false,
        ];
        yield 'two levels beneath it' => [
            'cn=a,cn=staff,' . $container,
            false,
        ];
        yield 'elsewhere' => [
            'cn=staff,dc=foo,dc=bar',
            false,
        ];
    }
}
