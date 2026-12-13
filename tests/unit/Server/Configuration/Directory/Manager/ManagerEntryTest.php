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
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Manager\ManagerEntry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ManagerEntryTest extends TestCase
{
    private const HASH = '{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=';

    private ManagerEntry $subject;

    protected function setUp(): void
    {
        $this->subject = new ManagerEntry();
    }

    public function test_the_seed_holds_the_configured_password_and_points_at_the_manager_policy(): void
    {
        $seed = $this->subject->seed(TestServerOptions::defaults()->setManagerPassword(self::HASH));

        self::assertSame(
            [[self::HASH], [ConfigDn::ManagerPolicy->value]],
            [
                $seed->get('userPassword')?->getValues(),
                $seed->get('pwdPolicySubentry')?->getValues(),
            ],
        );
    }

    public function test_with_no_password_configured_the_seed_holds_none(): void
    {
        self::assertFalse($this->subject->seed(TestServerOptions::defaults())->has('userPassword'));
    }

    public function test_a_password_the_manager_changed_overrides_the_configured_one(): void
    {
        $options = TestServerOptions::defaults()->setManagerPassword(self::HASH);

        self::assertTrue($this->subject->isOverridden(
            $this->subject->seed($options)->set(
                'userPassword',
                '{SHA}another',
            ),
            $options,
        ));
    }

    public function test_the_configured_password_still_stored_is_not_overridden(): void
    {
        $options = TestServerOptions::defaults()->setManagerPassword(self::HASH);

        self::assertFalse($this->subject->isOverridden(
            $this->subject->seed($options),
            $options,
        ));
    }

    public function test_the_manager_governed_by_its_own_policy_is_valid(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults())->set(
            'pwdPolicySubentry',
            'CN=Manager,CN=System Policies,CN=Config',
        ));
    }

    public function test_the_manager_read_without_its_linked_policy_pointer_is_valid(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults())->reset('pwdPolicySubentry'));
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function otherPolicyPointerProvider(): iterable
    {
        yield 'another policy' => [['cn=weak,dc=foo,dc=bar']];
        yield 'an entry that is no policy' => [[ConfigDn::Root->value]];
        yield 'its own policy and another' => [[
            ConfigDn::ManagerPolicy->value,
            'cn=weak,dc=foo,dc=bar',
        ]];
        yield 'a value that is no DN' => [['not a dn']];
    }

    /**
     * @param list<string> $pointers
     */
    #[DataProvider('otherPolicyPointerProvider')]
    public function test_the_manager_pointing_at_any_policy_but_its_own_is_refused(array $pointers): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults())->set(
            'pwdPolicySubentry',
            ...$pointers,
        ));
    }

    public function test_with_no_password_configured_a_stored_one_is_not_an_override(): void
    {
        $options = TestServerOptions::defaults();

        self::assertFalse($this->subject->isOverridden(
            $this->subject->seed($options)->set(
                'userPassword',
                self::HASH,
            ),
            $options,
        ));
    }
}
