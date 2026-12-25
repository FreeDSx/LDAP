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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Seed;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SystemPolicyEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SystemPolicyEntryTest extends TestCase
{
    private SystemPolicyEntry $subject;

    protected function setUp(): void
    {
        $this->subject = SystemPolicyEntry::forManager();
    }

    public function test_the_manager_and_the_nodes_each_have_a_policy_of_their_own(): void
    {
        $options = TestServerOptions::defaults();
        $manager = $this->subject->seed($options);
        $nodes = SystemPolicyEntry::forNodes()->seed($options);

        self::assertSame(
            [
                [ConfigDn::ManagerPolicy->value, ['manager']],
                [ConfigDn::NodePolicy->value, ['nodes']],
            ],
            [
                [$manager->getDn()->toString(), $manager->get('cn')?->getValues()],
                [$nodes->getDn()->toString(), $nodes->get('cn')?->getValues()],
            ],
        );
    }

    public function test_the_seeded_policy_never_locks_expires_or_forces_a_change(): void
    {
        $policy = PasswordPolicy::fromEntry($this->subject->seed(TestServerOptions::defaults()));

        self::assertSame(
            [false, 0, false],
            [
                $policy->lockout->enabled,
                $policy->expiration->maxAge,
                $policy->change->mustChange,
            ],
        );
    }

    public function test_the_seeded_policy_delays_wrong_passwords_up_to_five_seconds_over_five_minutes(): void
    {
        $policy = PasswordPolicy::fromEntry($this->subject->seed(TestServerOptions::defaults()));

        self::assertSame(
            [1, 5, 300],
            [
                $policy->lockout->minDelay,
                $policy->lockout->maxDelay,
                $policy->lockout->failureCountInterval,
            ],
        );
    }

    public function test_only_the_manager_is_given_a_minimum_password_length(): void
    {
        $options = TestServerOptions::defaults();

        self::assertSame(
            [15, null],
            [
                PasswordPolicy::fromEntry($this->subject->seed($options))->quality->minLength,
                PasswordPolicy::fromEntry(SystemPolicyEntry::forNodes()->seed($options))->quality->minLength,
            ],
        );
    }

    public function test_a_tuned_policy_is_never_an_override_of_the_configuration(): void
    {
        $options = TestServerOptions::defaults();

        self::assertSame(
            [],
            $this->subject->overridden(
                $this->subject->seed($options)->set(
                    'pwdLockout',
                    'TRUE',
                ),
                $options,
            ),
        );
    }

    public function test_a_change_that_leaves_no_usable_policy_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults())->reset('pwdAttribute'));
    }

    #[DataProvider('lockingSettingProvider')]
    public function test_the_node_policy_refuses_a_setting_that_could_lock_a_node(
        string $attribute,
        string $value,
    ): void {
        $nodes = SystemPolicyEntry::forNodes();

        $this->expectException(InvalidArgumentException::class);

        $nodes->assertValid($nodes->seed(TestServerOptions::defaults())->set(
            $attribute,
            $value,
        ));
    }

    #[DataProvider('lockingSettingProvider')]
    public function test_the_manager_policy_may_be_tuned_to_lock(
        string $attribute,
        string $value,
    ): void {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults())->set(
            $attribute,
            $value,
        ));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function lockingSettingProvider(): iterable
    {
        yield 'lockout' => [
            'pwdLockout',
            'TRUE',
        ];
        yield 'a forced change' => [
            'pwdMustChange',
            'TRUE',
        ];
        yield 'expiry' => [
            'pwdMaxAge',
            '60',
        ];
        yield 'an idle lockout' => [
            'pwdMaxIdle',
            '60',
        ];
    }

    public function test_the_node_policy_accepts_an_idle_lockout_turned_off(): void
    {
        $nodes = SystemPolicyEntry::forNodes();

        $this->expectNotToPerformAssertions();

        $nodes->assertValid($nodes->seed(TestServerOptions::defaults())->set(
            'pwdMaxIdle',
            '0',
        ));
    }

    #[DataProvider('cheapSchemeProvider')]
    public function test_a_system_policy_refuses_a_scheme_below_the_minimum_hash_cost(
        SystemPolicyEntry $policy,
        string $scheme,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('A system password policy can only store with a scheme that meets');

        $policy->assertValid($policy->seed(TestServerOptions::defaults())->set(
            'pwdStorageScheme',
            $scheme,
        ));
    }

    /**
     * @return iterable<string, array{SystemPolicyEntry, string}>
     */
    public static function cheapSchemeProvider(): iterable
    {
        yield 'the manager under ssha' => [
            SystemPolicyEntry::forManager(),
            'ssha',
        ];
        yield 'the nodes under clear' => [
            SystemPolicyEntry::forNodes(),
            'clear',
        ];
        yield 'the manager under scram-sha-256' => [
            SystemPolicyEntry::forManager(),
            'scram-sha-256',
        ];
    }

    public function test_the_node_policy_stores_node_secrets_as_scram_verifiers(): void
    {
        $nodes = SystemPolicyEntry::forNodes();
        $seeded = $nodes->seed(TestServerOptions::defaults());

        $nodes->assertValid($seeded);

        self::assertSame(
            [
                PasswordStorageScheme::ScramSha256,
                null,
            ],
            [
                PasswordPolicy::fromEntry($seeded)->storageScheme,
                PasswordPolicy::fromEntry($this->subject->seed(TestServerOptions::defaults()))->storageScheme,
            ],
        );
    }

    #[DataProvider('strongSchemeProvider')]
    public function test_a_system_policy_may_store_with_a_scheme_at_the_minimum_hash_cost(string $scheme): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults())->set(
            'pwdStorageScheme',
            $scheme,
        ));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function strongSchemeProvider(): iterable
    {
        yield 'argon2id' => ['argon2id'];
        yield 'bcrypt' => ['bcrypt'];
    }

    public function test_a_change_dropping_the_policy_object_class_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('pwdPolicy');

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults())->remove(
            'objectClass',
            'pwdPolicy',
        ));
    }
}
