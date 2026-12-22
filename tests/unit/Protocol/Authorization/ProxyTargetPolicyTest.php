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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Authorization;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Protocol\Authorization\ProxyTargetPolicy;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Protocol\ProxyTargetPolicyFixture;

final class ProxyTargetPolicyTest extends TestCase
{
    private const DN = 'cn=alice,dc=example,dc=com';

    private ProxyTargetPolicy $subject;

    protected function setUp(): void
    {
        $this->subject = ProxyTargetPolicyFixture::policy(FrozenClock::fromString('2026-05-20T12:00:00Z'));
    }

    public function test_a_usable_account_may_be_acted_as(): void
    {
        self::assertFalse($this->subject->refuses(Entry::fromArray(self::DN)));
    }

    public function test_the_manager_may_not_be_acted_as(): void
    {
        self::assertTrue($this->subject->refuses(Entry::fromArray(ConfigDn::Manager->value)));
    }

    /**
     * @param array<string, string> $state
     */
    #[DataProvider('unusableStateProvider')]
    public function test_an_account_that_may_not_bind_may_not_be_acted_as(array $state): void
    {
        self::assertTrue($this->subject->refuses(Entry::fromArray(
            self::DN,
            $state,
        )));
    }

    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function unusableStateProvider(): iterable
    {
        yield 'disabled' => [
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
        ];
        yield 'not yet valid' => [[PasswordPolicyOid::NAME_PWD_START_TIME => '20270101000000Z']];
        yield 'no longer valid' => [[PasswordPolicyOid::NAME_PWD_END_TIME => '20260101000000Z']];
    }

    public function test_an_account_locked_by_failed_binds_may_be_acted_as(): void
    {
        self::assertFalse($this->subject->refuses(Entry::fromArray(
            self::DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => '20260520115900Z'],
        )));
    }

    public function test_an_unreadable_value_the_decision_ignores_leaves_the_account_usable(): void
    {
        self::assertFalse($this->subject->refuses(Entry::fromArray(
            self::DN,
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME => 'not-a-time'],
        )));
    }

    public function test_an_unreadable_disable_or_window_refuses_the_account(): void
    {
        self::assertTrue($this->subject->refuses(Entry::fromArray(
            self::DN,
            [PasswordPolicyOid::NAME_PWD_END_TIME => 'not-a-time'],
        )));
    }
}
