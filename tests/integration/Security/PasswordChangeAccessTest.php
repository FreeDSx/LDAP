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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

use function array_map;
use function preg_quote;
use function sprintf;

/**
 * Who may change a password, whichever of the two operations changes it.
 */
final class PasswordChangeAccessTest extends ServerTestCase
{
    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const HELPDESK_DN = 'cn=helpdesk,dc=foo,dc=bar';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const FROZEN_DN = 'cn=history-user,dc=foo,dc=bar';

    private const MUST_CHANGE_DN = 'cn=reset-user,dc=foo,dc=bar';

    private const MUST_CHANGE_ALLOWED_DN = 'cn=reset-proxy,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    private const NEW_PASSWORD = 'a-new-password';

    public function setUp(): void
    {
        $this->setServerMode('ldap-password-policy');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--password-rules',
                '--log',
            ],
        );
    }

    #[DataProvider('operationProvider')]
    public function test_only_a_holder_of_modify_of_the_password_changes_another_accounts(string $operation): void
    {
        self::assertSame(
            [ResultCode::INSUFFICIENT_ACCESS_RIGHTS, ResultCode::SUCCESS],
            [
                $this->changeResult(
                    $operation,
                    self::USER_DN,
                    self::HELPDESK_DN,
                ),
                $this->changeResult(
                    $operation,
                    self::HELPDESK_DN,
                    self::USER_DN,
                ),
            ],
        );
        $this->ldapClient()->bind(
            self::USER_DN,
            self::NEW_PASSWORD,
        );
    }

    #[DataProvider('operationProvider')]
    public function test_a_deny_of_modifying_the_password_stops_everyone_its_owner_included(string $operation): void
    {
        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ],
            array_map(
                fn(string $who): int => $this->changeResult(
                    $operation,
                    $who,
                    self::FROZEN_DN,
                ),
                [
                    self::FROZEN_DN,
                    self::HELPDESK_DN,
                    self::ADMIN_DN,
                ],
            ),
        );
    }

    #[DataProvider('operationProvider')]
    public function test_a_required_change_is_stopped_by_a_deny_of_every_modify_without_an_allow_ahead_of_it(
        string $operation,
    ): void {
        self::assertSame(
            [ResultCode::INSUFFICIENT_ACCESS_RIGHTS, ResultCode::SUCCESS],
            [
                $this->changeResult(
                    $operation,
                    self::MUST_CHANGE_DN,
                    self::MUST_CHANGE_DN,
                ),
                $this->changeResult(
                    $operation,
                    self::MUST_CHANGE_ALLOWED_DN,
                    self::MUST_CHANGE_ALLOWED_DN,
                ),
            ],
        );
    }

    #[DataProvider('operationProvider')]
    public function test_a_changed_password_is_logged_with_the_operation_that_changed_it(string $operation): void
    {
        $this->changeResult(
            $operation,
            self::HELPDESK_DN,
            self::USER_DN,
        );
        $marker = sprintf(
            "operation='%s'",
            $operation,
        );

        self::assertMatchesRegularExpression(
            sprintf(
                '/^\[info\] %s.* %s/m',
                preg_quote(
                    ServerEvent::PasswordModifySuccess->messageTemplate(),
                    '/',
                ),
                $marker,
            ),
            $this->waitForServerOutput($marker),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function operationProvider(): iterable
    {
        yield 'a password modify' => ['password_modify'];
        yield 'a modify' => ['modify'];
    }

    private function changeResult(
        string $operation,
        string $who,
        string $target,
    ): int {
        $client = $this->buildClient('tcp');
        $client->bind(
            $who,
            self::PASSWORD,
        );

        try {
            $client->sendAndReceive(self::changeRequest(
                $operation,
                $target,
            ));
        } catch (OperationException $e) {
            return $e->getCode();
        } finally {
            $client->unbind();
        }

        return ResultCode::SUCCESS;
    }

    private static function changeRequest(
        string $operation,
        string $target,
    ): RequestInterface {
        return $operation === 'modify'
            ? Operations::modify(
                $target,
                Change::replace(
                    'userPassword',
                    self::NEW_PASSWORD,
                ),
            )
            : new PasswordModifyRequest(
                $target,
                null,
                self::NEW_PASSWORD,
            );
    }
}
