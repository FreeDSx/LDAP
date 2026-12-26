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

use Closure;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

/**
 * End-to-end naming of the access rule behind a denial.
 */
final class AccessDenialRuleTest extends ServerTestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const OTHER_DN = 'cn=alice,ou=people,dc=foo,dc=bar';

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('pcntl')) {
            return;
        }

        static::initSharedServer(
            'ldap-backend-storage',
            'tcp',
            [
                '--allow-proxy',
                '--monitor',
                '--log',
            ],
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    /**
     * @param Closure(LdapClient): mixed $request
     */
    #[DataProvider('deniedRequestProvider')]
    public function test_a_denial_is_logged_with_its_rule_and_answered_without_it(
        Closure $request,
        ServerEvent $event,
        string $rule,
    ): void {
        $this->authenticateUser();

        try {
            $request($this->ldapClient());
            self::fail('The request should have been denied.');
        } catch (OperationException $e) {
            self::assertStringNotContainsString(
                'built-in:',
                $e->getMessage(),
            );
        }
        $marker = sprintf(
            "rule='%s'",
            $rule,
        );

        self::assertMatchesRegularExpression(
            sprintf(
                '/^\[notice\] %s.* %s/m',
                preg_quote(
                    $event->messageTemplate(),
                    '/',
                ),
                preg_quote(
                    $marker,
                    '/',
                ),
            ),
            $this->waitForServerOutput($marker),
        );
    }

    /**
     * @return iterable<string, array{Closure(LdapClient): mixed, ServerEvent, string}>
     */
    public static function deniedRequestProvider(): iterable
    {
        yield 'a write no rule allows' => [
            static fn(LdapClient $client): mixed => $client->delete(self::OTHER_DN),
            ServerEvent::AuthorizationDeniedWrite,
            'built-in:no-rule',
        ];
        yield 'a write within a naming context the server owns' => [
            static fn(LdapClient $client): mixed => $client->delete('cn=server,cn=config'),
            ServerEvent::AuthorizationDeniedWrite,
            'built-in:server-owned-entries',
        ];
        yield 'a read a rule denies' => [
            static fn(LdapClient $client): mixed => $client->readOrFail('cn=monitor'),
            ServerEvent::AuthorizationDeniedRead,
            'built-in:monitor-access',
        ];
        yield 'a control no rule allows' => [
            static fn(LdapClient $client): mixed => $client->sendAndReceive(
                Operations::modify(
                    self::USER_DN,
                    Change::replace(
                        'userPassword',
                        '12345',
                    ),
                ),
                Controls::relaxRules(),
            ),
            ServerEvent::ControlAuthorizationDenied,
            'built-in:no-rule',
        ];
        yield 'a proxied identity outside the grant' => [
            static fn(LdapClient $client): mixed => $client->sendAndReceive(
                Operations::whoami(),
                Controls::proxyAuthorization(AuthzId::fromString('dn:dc=foo,dc=bar')),
            ),
            ServerEvent::ProxyAuthorizationDenied,
            'built-in:no-rule',
        ];
    }
}
