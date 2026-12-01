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

namespace Tests\Integration\FreeDSx\Ldap\Security;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslExchange;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslExchangeInput;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Mechanism\PlainMechanism;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class SaslPlainStoredPasswordsTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private SaslExchange $exchange;

    protected function setUp(): void
    {
        $this->exchange = $this->containerFor(EntryFixture::inMemoryStorage(
            Entry::fromArray(
                'dc=foo,dc=bar',
                [
                    'objectClass' => ['domain'],
                    'dc' => ['foo'],
                ],
            ),
            Entry::fromArray(
                self::USER_DN,
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ['user'],
                    'sn' => ['User'],
                    'userPassword' => [
                        'first-password',
                        'second-password',
                    ],
                ],
            ),
        ))->forConnection(
            $this->createMock(Socket::class),
            new ConnectionContext(),
        )->get(SaslExchange::class);
    }

    public function test_plain_authenticates_with_the_first_stored_password(): void
    {
        self::assertSame(
            [true, self::USER_DN],
            $this->plain('first-password'),
        );
    }

    public function test_plain_authenticates_with_a_later_stored_password(): void
    {
        self::assertSame(
            [true, self::USER_DN],
            $this->plain('second-password'),
        );
    }

    public function test_plain_refuses_a_password_matching_no_stored_value(): void
    {
        self::assertSame(
            [false, null],
            $this->plain('third-password'),
        );
    }

    /**
     * @return array{bool, ?string}
     */
    private function plain(string $password): array
    {
        $credentials = "\0" . self::USER_DN . "\0" . $password;

        $result = $this->exchange->run(new SaslExchangeInput(
            challenge: (new PlainMechanism())->challenge(serverMode: true),
            mechName: MechanismName::PLAIN,
            initialMessage: new LdapMessageRequest(
                1,
                new SaslBindRequest(
                    'PLAIN',
                    $credentials,
                ),
            ),
            initialCredentials: $credentials,
        ));

        return [
            $result->getContext()->isAuthenticated(),
            $result->getResolvedDn()?->toString(),
        ];
    }
}
