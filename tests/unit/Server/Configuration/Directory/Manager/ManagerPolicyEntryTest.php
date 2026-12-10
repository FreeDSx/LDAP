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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Manager;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\Manager\ManagerPolicyEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ManagerPolicyEntryTest extends TestCase
{
    private ManagerPolicyEntry $subject;

    protected function setUp(): void
    {
        $this->subject = new ManagerPolicyEntry();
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

    public function test_a_tuned_policy_is_never_an_override_of_the_configuration(): void
    {
        $options = TestServerOptions::defaults();

        self::assertFalse($this->subject->isOverridden(
            $this->subject->seed($options)->set(
                'pwdLockout',
                'TRUE',
            ),
            $options,
        ));
    }

    public function test_a_change_that_leaves_no_usable_policy_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults())->reset('pwdAttribute'));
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
