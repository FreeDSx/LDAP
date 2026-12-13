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
 * A listener with neither TLS nor a unix socket, where no confidentiality requirement could ever be satisfied.
 */
final class AuthSettingsWithoutTlsTest extends ServerTestCase
{
    private const AUTH_DN = ConfigDn::Auth->value;

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    #[DataProvider('requirementProvider')]
    public function test_a_confidentiality_requirement_the_listener_cannot_satisfy_is_refused_and_changes_nothing(
        string $requirement,
    ): void {
        $this->createServerProcess(
            'tcp',
            [
                '--storage=sqlite',
                '--manager',
            ],
        );

        self::assertSame(
            [ResultCode::CONSTRAINT_VIOLATION, 'none'],
            $this->asManager(static function (LdapClient $manager) use ($requirement): array {
                try {
                    $manager->sendAndReceive(Operations::modify(
                        self::AUTH_DN,
                        Change::replace(
                            'freeDSxAuthConfidentiality',
                            $requirement,
                        ),
                    ));
                    $code = null;
                } catch (OperationException $e) {
                    $code = $e->getCode();
                }

                return [
                    $code,
                    $manager->read(self::AUTH_DN)?->get('freeDSxAuthConfidentiality')?->firstValue(),
                ];
            }),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function requirementProvider(): iterable
    {
        yield 'credential binds' => ['credentialBind'];
        yield 'all operations' => ['allOperations'];
    }
}
