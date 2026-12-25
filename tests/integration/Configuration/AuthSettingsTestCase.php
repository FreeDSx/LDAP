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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\PlainOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

/**
 * Serves the authentication settings from cn=config, where the manager changes them for new connections.
 */
abstract class AuthSettingsTestCase extends ServerTestCase
{
    private const AUTH_DN = ConfigDn::Auth->value;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();
    }

    public function test_an_anonymous_bind_the_manager_allows_is_accepted_on_a_new_connection(): void
    {
        $this->startServer();
        $refusedCode = $this->anonymousBindFailure();

        $this->changeSetting(
            'freeDSxAuthAllowAnonymous',
            'TRUE',
        );

        self::assertSame(
            [ResultCode::INAPPROPRIATE_AUTHENTICATION, null],
            [$refusedCode, $this->anonymousBindFailure()],
        );
    }

    public function test_a_confidentiality_requirement_the_manager_sets_refuses_a_cleartext_bind_until_starttls(): void
    {
        $this->startServer();

        $this->changeSetting(
            'freeDSxAuthConfidentiality',
            'credentialBind',
        );
        $client = $this->buildClient('tcp');
        $refusedCode = $this->bindFailure($client);
        $client->startTls();

        self::assertSame(
            [ResultCode::CONFIDENTIALITY_REQUIRED, null],
            [$refusedCode, $this->bindFailure($client)],
        );
    }

    public function test_authentication_the_manager_requires_refuses_a_search_without_a_bind_on_a_new_connection(): void
    {
        $this->startServer(['--allow-anonymous-writes']);
        $acceptedCode = $this->unboundSearchFailure();

        $this->changeSetting(
            'freeDSxAuthRequired',
            'TRUE',
        );

        self::assertSame(
            [null, ResultCode::INSUFFICIENT_ACCESS_RIGHTS],
            [$acceptedCode, $this->unboundSearchFailure()],
        );
    }

    public function test_a_sasl_mechanism_the_manager_allows_is_offered_on_a_new_connection(): void
    {
        $this->startServer();
        $refused = [$this->offeredMechanisms(), $this->plainBindFailure()];

        $this->changeSetting(
            'freeDSxAuthSaslMechanism',
            'PLAIN',
        );

        self::assertSame(
            [
                [[], ResultCode::AUTH_METHOD_UNSUPPORTED],
                [['PLAIN'], null],
            ],
            [
                $refused,
                [$this->offeredMechanisms(), $this->plainBindFailure()],
            ],
        );
    }

    public function test_the_cleartext_bind_warning_judges_the_stored_requirement_on_each_reload_and_restart(): void
    {
        $warning = ServerEvent::CleartextBindsAllowed->messageTemplate();
        $firstStart = $this->startServer();

        $reload = $this->changeSetting(
            'freeDSxAuthAllowAnonymous',
            'TRUE',
        );
        $this->changeSetting(
            'freeDSxAuthConfidentiality',
            'credentialBind',
        );
        $restart = $this->startServer(['--keep-db']);

        self::assertSame(
            [true, true, false],
            [
                str_contains(
                    $firstStart,
                    $warning,
                ),
                str_contains(
                    $reload,
                    $warning,
                ),
                str_contains(
                    $restart,
                    $warning,
                ),
            ],
        );
    }

    #[DataProvider('refusedValueProvider')]
    public function test_a_value_the_setting_does_not_accept_is_refused_and_changes_nothing(
        string $attribute,
        string $value,
        int $expectedCode,
        string $storedValue,
    ): void {
        $this->startServer();

        $refusedCode = $this->asManager(static function (LdapClient $manager) use ($attribute, $value): ?int {
            try {
                $manager->sendAndReceive(Operations::modify(
                    self::AUTH_DN,
                    Change::replace(
                        $attribute,
                        $value,
                    ),
                ));

                return null;
            } catch (OperationException $e) {
                return $e->getCode();
            }
        });

        self::assertSame(
            [$expectedCode, $storedValue],
            [$refusedCode, $this->storedSetting($attribute)],
        );
    }

    /**
     * @return iterable<string, array{string, string, int, string}>
     */
    public static function refusedValueProvider(): iterable
    {
        yield 'an unknown requirement' => [
            'freeDSxAuthConfidentiality',
            'tls',
            ResultCode::CONSTRAINT_VIOLATION,
            'none',
        ];
        yield 'a boolean that is not one' => [
            'freeDSxAuthRequired',
            'yes',
            ResultCode::INVALID_ATTRIBUTE_SYNTAX,
            'TRUE',
        ];
        yield 'a SASL mechanism the server does not have' => [
            'freeDSxAuthSaslMechanism',
            'DIGEST-MD5',
            ResultCode::CONSTRAINT_VIOLATION,
            'EXTERNAL',
        ];
    }

    /**
     * The runner and storage the server is started with.
     *
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    /**
     * @param list<string> $extraArgs
     * @return string what the server wrote while starting
     */
    private function startServer(array $extraArgs = []): string
    {
        return $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--manager',
                '--log',
                ...$extraArgs,
            ],
        );
    }

    /**
     * @return string what the server wrote up to adopting the change
     */
    private function changeSetting(
        string $attribute,
        string $value,
    ): string {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::AUTH_DN,
            Change::replace(
                $attribute,
                $value,
            ),
        )));

        return $this->waitForServerOutput('Server configuration reloaded');
    }

    private function anonymousBindFailure(): ?int
    {
        try {
            $this->buildClient('tcp')->sendAndReceive(Operations::bindAnonymously());

            return null;
        } catch (BindException|OperationException $e) {
            return $e->getCode();
        }
    }

    private function bindFailure(LdapClient $client): ?int
    {
        try {
            $client->bind(
                self::USER_DN,
                self::PASSWORD,
            );

            return null;
        } catch (BindException $e) {
            return $e->getCode();
        }
    }

    /**
     * @return array<string>
     */
    private function offeredMechanisms(): array
    {
        return $this->buildClient('tcp')->read(
            '',
            ['supportedSaslMechanisms'],
        )?->get('supportedSaslMechanisms')?->getValues() ?? [];
    }

    private function plainBindFailure(): ?int
    {
        try {
            $this->buildClient('tcp')->bindSasl(
                (new PlainOptions())
                    ->setUsername(self::USER_DN)
                    ->setPassword(self::PASSWORD),
                MechanismName::PLAIN,
            );

            return null;
        } catch (BindException $e) {
            return $e->getCode();
        }
    }

    private function unboundSearchFailure(): ?int
    {
        try {
            $this->buildClient('tcp')->search(Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useBaseScope());

            return null;
        } catch (OperationException $e) {
            return $e->getCode();
        }
    }

    private function storedSetting(string $attribute): ?string
    {
        return $this->asManager(static fn(LdapClient $manager): ?string => $manager->read(self::AUTH_DN)
            ?->get($attribute)
            ?->firstValue());
    }
}
