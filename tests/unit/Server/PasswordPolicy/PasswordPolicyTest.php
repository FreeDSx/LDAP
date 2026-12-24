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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PasswordPolicyTest extends TestCase
{
    public function test_defaults_apply_for_an_empty_policy(): void
    {
        $policy = new PasswordPolicy();

        self::assertSame(
            AttributeTypeOid::NAME_USER_PASSWORD,
            $policy->pwdAttribute,
        );
        self::assertNull($policy->quality->minLength);
        self::assertNull($policy->lockout->enabled);
        self::assertNull($policy->lockout->maxFailure);
        self::assertNull($policy->change->mustChange);
        self::assertNull($policy->expiration->maxAge);
    }

    public function test_named_args_construction_via_sub_dtos(): void
    {
        $policy = new PasswordPolicy(
            quality: new PasswordQualityRules(minLength: 8),
            lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 5,
            ),
        );

        self::assertSame(
            8,
            $policy->quality->minLength,
        );
        self::assertTrue($policy->lockout->enabled);
        self::assertSame(
            5,
            $policy->lockout->maxFailure,
        );
        self::assertSame(
            300,
            $policy->lockout->duration,
        );
    }

    public function test_the_standard_policy_keeps_its_own_value_for_each_one_not_given(): void
    {
        self::assertEquals(
            new PasswordPolicy(
                quality: new PasswordQualityRules(
                    minLength: 12,
                    inHistory: 5,
                    checkQuality: 1,
                ),
                change: new PasswordChangeRules(mustChange: true),
                expiration: new PasswordExpirationRules(maxAge: 7776000),
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 300,
                    maxFailure: 20,
                    minDelay: 2,
                    maxDelay: 2,
                ),
                storageScheme: PasswordStorageScheme::ScramSha256,
            ),
            PasswordPolicy::standard(
                quality: new PasswordQualityRules(inHistory: 5),
                change: new PasswordChangeRules(mustChange: true),
                expiration: new PasswordExpirationRules(maxAge: 7776000),
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 300,
                    maxFailure: 20,
                ),
                storageScheme: PasswordStorageScheme::ScramSha256,
            ),
        );
    }

    public function test_every_value_given_to_the_standard_policy_replaces_its_own(): void
    {
        $quality = new PasswordQualityRules(
            minLength: 8,
            maxLength: 128,
            inHistory: 5,
            checkQuality: 2,
        );
        $lockout = new PasswordLockoutRules(
            enabled: true,
            duration: 300,
            maxFailure: 20,
            failureCountInterval: 900,
            maxRecordedFailure: 50,
            minDelay: 1,
            maxDelay: 8,
        );

        self::assertEquals(
            new PasswordPolicy(
                quality: $quality,
                lockout: $lockout,
            ),
            PasswordPolicy::standard(
                quality: $quality,
                lockout: $lockout,
            ),
        );
    }

    #[DataProvider('minDelayProvider')]
    public function test_the_standard_delay_never_grows_when_only_its_minimum_is_given(PasswordLockoutRules $given): void
    {
        $lockout = PasswordPolicy::standard(lockout: $given)->lockout;

        self::assertSame(
            [$given->minDelay, $given->minDelay],
            [$lockout->minDelay, $lockout->maxDelay],
        );
    }

    /**
     * @return iterable<string, array{PasswordLockoutRules}>
     */
    public static function minDelayProvider(): iterable
    {
        yield 'longer than the standard one' => [new PasswordLockoutRules(minDelay: 5)];
        yield 'none' => [new PasswordLockoutRules(minDelay: 0)];
    }

    public function test_from_entry_decodes_full_policy(): void
    {
        $entry = Entry::fromArray(
            'cn=default,ou=policies,dc=example,dc=com',
            [
                'pwdAttribute' => 'userPassword',
                'pwdMinAge' => '60',
                'pwdMaxAge' => '7776000',
                'pwdInHistory' => '5',
                'pwdCheckQuality' => '2',
                'pwdMinLength' => '8',
                'pwdMaxLength' => '128',
                'pwdExpireWarning' => '604800',
                'pwdGraceAuthNLimit' => '3',
                'pwdGraceExpiry' => '86400',
                'pwdLockout' => 'TRUE',
                'pwdLockoutDuration' => '900',
                'pwdMaxFailure' => '5',
                'pwdFailureCountInterval' => '300',
                'pwdMustChange' => 'TRUE',
                'pwdAllowUserChange' => 'TRUE',
                'pwdSafeModify' => 'FALSE',
                'pwdMinDelay' => '1',
                'pwdMaxDelay' => '60',
                'pwdMaxIdle' => '2592000',
            ],
        );

        $policy = PasswordPolicy::fromEntry($entry);

        self::assertSame(
            'userPassword',
            $policy->pwdAttribute,
        );

        self::assertSame(
            8,
            $policy->quality->minLength,
        );
        self::assertSame(
            128,
            $policy->quality->maxLength,
        );
        self::assertSame(
            5,
            $policy->quality->inHistory,
        );
        self::assertSame(
            2,
            $policy->quality->checkQuality,
        );

        self::assertSame(
            60,
            $policy->change->minAge,
        );
        self::assertTrue($policy->change->mustChange);
        self::assertTrue($policy->change->allowUserChange);
        self::assertFalse($policy->change->safeModify);

        self::assertSame(
            7776000,
            $policy->expiration->maxAge,
        );
        self::assertSame(
            604800,
            $policy->expiration->expireWarning,
        );
        self::assertSame(
            3,
            $policy->expiration->graceAuthnLimit,
        );
        self::assertSame(
            86400,
            $policy->expiration->graceExpiry,
        );
        self::assertSame(
            2592000,
            $policy->expiration->maxIdle,
        );

        self::assertTrue($policy->lockout->enabled);
        self::assertSame(
            900,
            $policy->lockout->duration,
        );
        self::assertSame(
            5,
            $policy->lockout->maxFailure,
        );
        self::assertSame(
            300,
            $policy->lockout->failureCountInterval,
        );
        self::assertSame(
            1,
            $policy->lockout->minDelay,
        );
        self::assertSame(
            60,
            $policy->lockout->maxDelay,
        );
    }

    public function test_from_entry_leaves_absent_fields_null(): void
    {
        $entry = Entry::fromArray(
            'cn=minimal,ou=policies,dc=example,dc=com',
            ['pwdAttribute' => 'userPassword'],
        );

        $policy = PasswordPolicy::fromEntry($entry);

        self::assertNull($policy->change->minAge);
        self::assertNull($policy->lockout->enabled);
        self::assertNull($policy->change->safeModify);
        self::assertNull($policy->quality->maxLength);
        self::assertNull($policy->expiration->maxIdle);
    }

    /**
     * @return array<string, array{0: string, 1: PasswordStorageScheme}>
     */
    public static function storageSchemeProvider(): array
    {
        return [
            'argon2id' => ['argon2id', PasswordStorageScheme::Argon2],
            'bcrypt' => ['bcrypt', PasswordStorageScheme::Bcrypt],
            'ssha' => ['ssha', PasswordStorageScheme::Ssha],
            'clear' => ['clear', PasswordStorageScheme::Clear],
            'scram-sha-256' => ['scram-sha-256', PasswordStorageScheme::ScramSha256],
            'mixed case' => ['BCrypt', PasswordStorageScheme::Bcrypt],
        ];
    }

    #[DataProvider('storageSchemeProvider')]
    public function test_from_entry_decodes_the_storage_scheme(
        string $value,
        PasswordStorageScheme $expected,
    ): void {
        $policy = PasswordPolicy::fromEntry(Entry::fromArray(
            'cn=scheme,ou=policies,dc=example,dc=com',
            [
                'pwdAttribute' => 'userPassword',
                'pwdStorageScheme' => $value,
            ],
        ));

        self::assertSame(
            $expected,
            $policy->storageScheme,
        );
    }

    public function test_from_entry_leaves_the_storage_scheme_null_when_absent(): void
    {
        $policy = PasswordPolicy::fromEntry(Entry::fromArray(
            'cn=minimal,ou=policies,dc=example,dc=com',
            ['pwdAttribute' => 'userPassword'],
        ));

        self::assertNull($policy->storageScheme);
    }

    public function test_from_entry_rejects_an_unknown_storage_scheme(): void
    {
        $this->expectException(PasswordPolicyException::class);

        PasswordPolicy::fromEntry(Entry::fromArray(
            'cn=bad,ou=policies,dc=example,dc=com',
            [
                'pwdAttribute' => 'userPassword',
                'pwdStorageScheme' => 'pbkdf2',
            ],
        ));
    }

    public function test_from_entry_accepts_lowercase_boolean(): void
    {
        $entry = Entry::fromArray(
            'cn=lower,ou=policies,dc=example,dc=com',
            [
                'pwdAttribute' => 'userPassword',
                'pwdLockout' => 'true',
            ],
        );

        $policy = PasswordPolicy::fromEntry($entry);

        self::assertTrue($policy->lockout->enabled);
    }

    public function test_from_entry_ignores_a_tagged_attribute(): void
    {
        $policy = PasswordPolicy::fromEntry(Entry::fromArray(
            'cn=tagged,ou=policies,dc=example,dc=com',
            [
                'pwdAttribute' => 'userPassword',
                'pwdLockout;x-tag' => 'TRUE',
                'pwdMaxFailure;x-tag' => '1',
            ],
        ));

        self::assertEquals(
            new PasswordLockoutRules(),
            $policy->lockout,
        );
    }

    public function test_from_entry_rejects_a_password_attribute_that_is_only_tagged(): void
    {
        $this->expectException(PasswordPolicyException::class);
        $this->expectExceptionMessage('missing the required pwdAttribute');

        PasswordPolicy::fromEntry(Entry::fromArray(
            'cn=tagged,ou=policies,dc=example,dc=com',
            ['pwdAttribute;x-tag' => 'userPassword'],
        ));
    }

    public function test_default_sub_dtos_have_all_null_fields(): void
    {
        $policy = new PasswordPolicy();

        self::assertNull($policy->quality->maxLength);
        self::assertNull($policy->quality->inHistory);
        self::assertNull($policy->change->mustChange);
        self::assertNull($policy->change->safeModify);
        self::assertNull($policy->expiration->maxAge);
        self::assertNull($policy->expiration->graceAuthnLimit);
        self::assertNull($policy->lockout->duration);
        self::assertNull($policy->lockout->minDelay);
    }

    public function test_from_entry_rejects_missing_pwd_attribute(): void
    {
        $entry = Entry::fromArray(
            'cn=bad,ou=policies,dc=example,dc=com',
            ['pwdMinLength' => '8'],
        );

        $this->expectException(PasswordPolicyException::class);
        $this->expectExceptionMessage('missing the required pwdAttribute');

        PasswordPolicy::fromEntry($entry);
    }

    public function test_from_entry_rejects_non_integer_value(): void
    {
        $entry = Entry::fromArray(
            'cn=bad,ou=policies,dc=example,dc=com',
            [
                'pwdAttribute' => 'userPassword',
                'pwdMinLength' => 'eight',
            ],
        );

        $this->expectException(PasswordPolicyException::class);
        $this->expectExceptionMessage('has an invalid value for pwdMinLength; expected a non-negative integer.');

        PasswordPolicy::fromEntry($entry);
    }

    public function test_from_entry_rejects_negative_integer_value(): void
    {
        $entry = Entry::fromArray(
            'cn=bad,ou=policies,dc=example,dc=com',
            [
                'pwdAttribute' => 'userPassword',
                'pwdMaxAge' => '-1',
            ],
        );

        $this->expectException(PasswordPolicyException::class);
        $this->expectExceptionMessage('expected a non-negative integer');

        PasswordPolicy::fromEntry($entry);
    }

    public function test_from_entry_rejects_non_boolean_value(): void
    {
        $entry = Entry::fromArray(
            'cn=bad,ou=policies,dc=example,dc=com',
            [
                'pwdAttribute' => 'userPassword',
                'pwdLockout' => 'maybe',
            ],
        );

        $this->expectException(PasswordPolicyException::class);
        $this->expectExceptionMessage('has a non-boolean value for pwdLockout.');

        PasswordPolicy::fromEntry($entry);
    }
}
