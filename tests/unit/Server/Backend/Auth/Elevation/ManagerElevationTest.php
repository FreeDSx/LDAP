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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\Elevation;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\EntryPin;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use PHPUnit\Framework\TestCase;

final class ManagerElevationTest extends TestCase
{
    private ManagerElevation $subject;

    protected function setUp(): void
    {
        $this->subject = new ManagerElevation();
    }

    public function test_an_identity_authenticated_as_the_manager_entry_is_the_manager(): void
    {
        $elevated = $this->subject->elevate(BindToken::fromDn('CN=Manager,CN=Config'));

        self::assertInstanceOf(
            ManagerToken::class,
            $elevated,
        );
        self::assertSame(
            'CN=Manager,CN=Config',
            $elevated->getUsername(),
        );
    }

    public function test_the_manager_is_still_held_to_a_password_change_its_policy_requires(): void
    {
        $token = BindToken::fromDn(ConfigDn::Manager->value);
        $token->markMustChangePassword();

        self::assertTrue($this->subject->elevate($token)->mustChangePassword());
    }

    public function test_the_manager_keeps_the_entry_it_authenticated_as(): void
    {
        $pin = new EntryPin('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');
        $token = BindToken::fromDn(ConfigDn::Manager->value);
        $token->pinToEntry($pin);

        $elevated = $this->subject->elevate($token);

        self::assertInstanceOf(
            ManagerToken::class,
            $elevated,
        );
        self::assertSame(
            $pin,
            $elevated->getEntryPin(),
        );
    }

    public function test_an_entry_named_manager_outside_the_configuration_tree_is_not_the_manager(): void
    {
        $token = BindToken::fromDn('cn=manager,dc=foo,dc=bar');

        self::assertSame(
            $token,
            $this->subject->elevate($token),
        );
    }

    public function test_an_identity_acting_for_another_as_the_manager_is_not_the_manager(): void
    {
        $token = BindToken::fromDn(
            ConfigDn::Manager->value,
            authorizingDn: new Dn('cn=user,dc=foo,dc=bar'),
        );

        self::assertSame(
            $token,
            $this->subject->elevate($token),
        );
    }
}
