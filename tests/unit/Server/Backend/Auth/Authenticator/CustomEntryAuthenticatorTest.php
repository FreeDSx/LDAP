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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\Authenticator;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\CustomEntryAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class CustomEntryAuthenticatorTest extends TestCase
{
    private PasswordAuthenticatableInterface&MockObject $custom;

    private CustomEntryAuthenticator $subject;

    protected function setUp(): void
    {
        $this->custom = $this->createMock(PasswordAuthenticatableInterface::class);
        $this->subject = new CustomEntryAuthenticator($this->custom);
    }

    #[DataProvider('resolvedEntryProvider')]
    public function test_the_custom_authenticator_is_asked_by_name_whatever_the_name_resolved_to(?Entry $entry): void
    {
        $token = BindToken::fromDn('cn=alice,dc=example,dc=com');
        $this->custom
            ->expects(self::once())
            ->method('authenticate')
            ->with(
                'alice',
                'secret',
            )
            ->willReturn($token);

        self::assertSame(
            $token,
            $this->subject->authenticateEntry(
                'alice',
                'secret',
                $entry,
            ),
        );
    }

    /**
     * @return iterable<string, array{?Entry}>
     */
    public static function resolvedEntryProvider(): iterable
    {
        yield 'no entry' => [null];
        yield 'an entry holding another password' => [
            Entry::fromArray(
                'cn=alice,dc=example,dc=com',
                ['userPassword' => 'other'],
            ),
        ];
        yield 'an entry without a password' => [Entry::fromArray('cn=alice,dc=example,dc=com')];
    }

    public function test_the_custom_authenticator_is_not_asked_again_about_a_name_it_refused(): void
    {
        $this->custom
            ->expects(self::never())
            ->method('authenticate');

        $this->subject->verifyDummy(
            'secret',
            new PasswordPolicy(),
        );
    }

    public function test_the_custom_authenticator_supplies_the_sasl_identity(): void
    {
        $identity = new SaslIdentity(
            ['secret'],
            new Dn('cn=alice,dc=example,dc=com'),
        );
        $this->custom
            ->method('getSaslIdentity')
            ->with(
                'alice',
                MechanismName::PLAIN,
            )
            ->willReturn($identity);

        self::assertSame(
            $identity,
            $this->subject->getSaslIdentity(
                'alice',
                MechanismName::PLAIN,
            ),
        );
    }
}
