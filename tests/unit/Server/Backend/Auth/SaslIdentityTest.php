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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use PHPUnit\Framework\TestCase;

final class SaslIdentityTest extends TestCase
{
    public function test_it_refuses_an_identity_without_a_password(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new SaslIdentity(
            // @phpstan-ignore argument.type
            [],
            new Dn('cn=user,dc=foo,dc=bar'),
        );
    }

    public function test_it_refuses_passwords_not_given_as_a_list(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new SaslIdentity(
            // @phpstan-ignore argument.type
            ['first' => 'secret'],
            new Dn('cn=user,dc=foo,dc=bar'),
        );
    }

    public function test_it_refuses_a_password_that_is_not_a_string(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new SaslIdentity(
            // @phpstan-ignore argument.type
            [123],
            new Dn('cn=user,dc=foo,dc=bar'),
        );
    }

    public function test_it_refuses_an_empty_password(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new SaslIdentity(
            [
                'secret',
                '',
            ],
            new Dn('cn=user,dc=foo,dc=bar'),
        );
    }

    public function test_the_shared_secret_is_the_first_password(): void
    {
        self::assertSame(
            'first',
            (new SaslIdentity(
                [
                    'first',
                    'second',
                ],
                new Dn('cn=user,dc=foo,dc=bar'),
            ))->sharedSecret(),
        );
    }

    public function test_a_recovered_shared_secret_is_kept_apart_from_the_stored_passwords(): void
    {
        $identity = new SaslIdentity(
            ['{CLEAR}secret'],
            new Dn('cn=user,dc=foo,dc=bar'),
            'secret',
        );

        self::assertSame(
            ['{CLEAR}secret'],
            $identity->passwords,
        );
        self::assertSame(
            'secret',
            $identity->sharedSecret(),
        );
    }
}
