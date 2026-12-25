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
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\ManagerEntry;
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

    public function test_the_seed_holds_the_configured_password(): void
    {
        $seed = $this->subject->seed(TestServerOptions::withManagerPassword(self::HASH));

        self::assertSame(
            [self::HASH],
            $seed->get('userPassword')?->getValues(),
        );
    }

    public function test_with_no_password_configured_the_seed_holds_none(): void
    {
        self::assertFalse($this->subject->seed(TestServerOptions::defaults())->has('userPassword'));
    }

    public function test_a_password_the_manager_changed_overrides_the_configured_one(): void
    {
        $options = TestServerOptions::withManagerPassword(self::HASH);

        self::assertSame(
            ['userPassword'],
            $this->subject->overridden(
                $this->subject->seed($options)->set(
                    'userPassword',
                    '{SHA}another',
                ),
                $options,
            ),
        );
    }

    public function test_the_configured_password_still_stored_is_not_overridden(): void
    {
        $options = TestServerOptions::withManagerPassword(self::HASH);

        self::assertSame(
            [],
            $this->subject->overridden(
                $this->subject->seed($options),
                $options,
            ),
        );
    }

    public function test_the_manager_as_seeded_is_valid(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults()));
    }

    public function test_the_manager_assigned_a_policy_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(ConfigDn::ManagerPolicy->value);

        $this->subject->assertValid($this->subject->seed(TestServerOptions::defaults())->set(
            'freeDSxPasswordPolicy',
            'cn=weak,dc=foo,dc=bar',
        ));
    }

    public function test_with_no_password_configured_a_stored_one_is_not_an_override(): void
    {
        $options = TestServerOptions::defaults();

        self::assertSame(
            [],
            $this->subject->overridden(
                $this->subject->seed($options)->set(
                    'userPassword',
                    self::HASH,
                ),
                $options,
            ),
        );
    }
}
