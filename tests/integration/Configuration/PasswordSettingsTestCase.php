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
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

/**
 * Serves the password settings from cn=config, where the manager changes them for new connections.
 */
abstract class PasswordSettingsTestCase extends ServerTestCase
{
    private const PASSWORD_DN = ConfigDn::Password->value;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--password-policy=lockout',
                '--manager',
                '--log',
            ],
        );
    }

    public function test_a_pre_hashed_password_the_manager_allows_is_stored_for_a_user_on_a_new_connection(): void
    {
        $refusedCode = $this->passwordWriteFailure(
            self::USER_DN,
            self::preHashed(),
        );

        $this->changeSetting(
            'freeDSxPasswordAllowPreHashed',
            'TRUE',
        );

        self::assertSame(
            [ResultCode::CONSTRAINT_VIOLATION, null],
            [
                $refusedCode,
                $this->passwordWriteFailure(
                    self::USER_DN,
                    self::preHashed(),
                ),
            ],
        );
    }

    public function test_a_password_maximum_the_manager_raises_leaves_a_second_value_to_the_schema(): void
    {
        $guardCode = $this->passwordWriteFailure(
            self::ADMIN_DN,
            'first-secret',
            'second-secret',
        );

        $this->changeSetting(
            'freeDSxPasswordMaxValues',
            '2',
        );

        self::assertSame(
            [ResultCode::CONSTRAINT_VIOLATION, ResultCode::ADMIN_LIMIT_EXCEEDED],
            [
                $guardCode,
                $this->passwordWriteFailure(
                    self::ADMIN_DN,
                    'first-secret',
                    'second-secret',
                ),
            ],
        );
    }

    public function test_every_successful_bind_is_recorded_once_the_manager_sets_the_precision_to_zero(): void
    {
        $withinDefault = $this->lastSuccessAfterTwoBinds();

        $this->changeSetting(
            'freeDSxPasswordLastSuccessPrecision',
            '0',
        );

        $atZero = $this->lastSuccessAfterTwoBinds();

        self::assertSame(
            [true, false],
            [
                $withinDefault[0] === $withinDefault[1],
                $atZero[0] === $atZero[1],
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
        $refusedCode = $this->asManager(static function (LdapClient $manager) use ($attribute, $value): ?int {
            try {
                $manager->sendAndReceive(Operations::modify(
                    self::PASSWORD_DN,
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
            [
                $refusedCode,
                $this->asManager(static fn(LdapClient $manager): ?string => $manager->read(
                    self::PASSWORD_DN,
                    [$attribute],
                )?->get($attribute)?->firstValue()),
            ],
        );
    }

    /**
     * @return iterable<string, array{string, string, int, string}>
     */
    public static function refusedValueProvider(): iterable
    {
        yield 'a negative precision' => [
            'freeDSxPasswordLastSuccessPrecision',
            '-1',
            ResultCode::CONSTRAINT_VIOLATION,
            '60',
        ];
        yield 'a precision that is not a number' => [
            'freeDSxPasswordLastSuccessPrecision',
            'soon',
            ResultCode::INVALID_ATTRIBUTE_SYNTAX,
            '60',
        ];
        yield 'a maximum below one' => [
            'freeDSxPasswordMaxValues',
            '0',
            ResultCode::CONSTRAINT_VIOLATION,
            '1',
        ];
        yield 'a maximum that is not a number' => [
            'freeDSxPasswordMaxValues',
            'many',
            ResultCode::INVALID_ATTRIBUTE_SYNTAX,
            '1',
        ];
        yield 'a boolean that is not one' => [
            'freeDSxPasswordAllowPreHashed',
            'yes',
            ResultCode::INVALID_ATTRIBUTE_SYNTAX,
            'FALSE',
        ];
    }

    /**
     * The runner and storage the server is started with.
     *
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    private function changeSetting(
        string $attribute,
        string $value,
    ): void {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::PASSWORD_DN,
            Change::replace(
                $attribute,
                $value,
            ),
        )));
        $this->waitForServerOutput('Server configuration reloaded');
    }

    /**
     * Replaces the user's passwords on a new connection bound as the writer, returning the refusal's code if any.
     */
    private function passwordWriteFailure(
        string $writerDn,
        string ...$passwords,
    ): ?int {
        $client = $this->buildClient('tcp');
        $client->bind(
            $writerDn,
            self::PASSWORD,
        );

        try {
            $client->sendAndReceive(Operations::modify(
                self::USER_DN,
                Change::replace(
                    'userPassword',
                    ...$passwords,
                ),
            ));

            return null;
        } catch (OperationException $e) {
            return $e->getCode();
        } finally {
            $client->close();
        }
    }

    /**
     * The stored pwdLastSuccess after each of two successful binds, each on a new connection.
     *
     * @return array{string, string}
     */
    private function lastSuccessAfterTwoBinds(): array
    {
        $first = $this->lastSuccessAfterBind();

        return [
            $first,
            $this->lastSuccessAfterBind(),
        ];
    }

    private function lastSuccessAfterBind(): string
    {
        $client = $this->buildClient('tcp');
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );
        $client->unbind();

        $stored = $this->asManager(static fn(LdapClient $manager): ?string => $manager->read(
            self::USER_DN,
            ['pwdLastSuccess'],
        )?->get('pwdLastSuccess')?->firstValue());
        self::assertNotNull($stored);

        return $stored;
    }

    private static function preHashed(): string
    {
        return '{SHA}' . base64_encode(sha1(
            'hashed-secret',
            true,
        ));
    }
}
