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
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use PHPUnit\Framework\TestCase;

final class DefaultPolicySourceTest extends TestCase
{
    /**
     * @var array<string, Entry>
     */
    private array $stored = [];

    private DefaultPolicySource $subject;

    protected function setUp(): void
    {
        $backend = $this->createStub(ReadBackendInterface::class);
        $backend->method('get')
            ->willReturnCallback(fn(Dn $dn): ?Entry => $this->stored[$dn->toString()] ?? null);

        $this->subject = new DefaultPolicySource(
            $backend,
            PasswordPolicy::standard(),
        );
    }

    public function test_the_initial_policy_applies_until_the_password_settings_are_stored(): void
    {
        self::assertEquals(
            PasswordPolicy::standard(),
            $this->subject->current()?->policy,
        );
    }

    public function test_there_is_no_default_before_anything_is_stored_without_an_initial_policy(): void
    {
        $subject = new DefaultPolicySource($this->createStub(ReadBackendInterface::class));

        self::assertNull($subject->current());
    }

    public function test_stored_settings_naming_no_default_leave_none_whatever_the_initial_policy(): void
    {
        $this->storeSettings(null);

        self::assertNull($this->subject->current());
    }

    public function test_a_changed_policy_and_a_moved_default_apply_on_the_next_read(): void
    {
        $this->storeSettings(ConfigDn::DefaultPasswordPolicy->value);
        $this->storeDefault(8);
        $first = $this->subject->current();

        $this->storeDefault(9);
        $changed = $this->subject->current();
        $this->storeSettings(null);

        self::assertSame(
            [8, 9, null],
            [
                $first?->policy->quality->minLength,
                $changed?->policy->quality->minLength,
                $this->subject->current(),
            ],
        );
    }

    public function test_a_default_that_is_not_stored_is_unreadable_and_says_why(): void
    {
        $this->storeSettings(ConfigDn::DefaultPasswordPolicy->value);

        try {
            $this->subject->current();
            self::fail('Expected the missing default policy to be unreadable.');
        } catch (UnreadablePasswordPolicyException $e) {
            self::assertSame(
                'The entry of the default password policy does not exist.',
                $e->getPrevious()?->getMessage(),
            );
        }
    }

    public function test_a_default_naming_an_entry_outside_the_shared_policies_is_unreadable(): void
    {
        $this->storeSettings('cn=policy,dc=foo,dc=bar');

        $this->expectException(UnreadablePasswordPolicyException::class);

        $this->subject->current();
    }

    private function storeSettings(?string $default): void
    {
        $this->stored[ConfigDn::Password->value] = Entry::fromArray(
            ConfigDn::Password->value,
            [
                'cn' => ['password'],
                ...($default === null ? [] : [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY => [$default]]),
            ],
        );
    }

    /**
     * @param int<0, max> $minLength
     */
    private function storeDefault(int $minLength): void
    {
        $this->stored[ConfigDn::DefaultPasswordPolicy->value] = PolicyEntry::build(
            ConfigDn::DefaultPasswordPolicy,
            PasswordPolicy::standard(quality: new PasswordQualityRules(minLength: $minLength)),
        );
    }
}
