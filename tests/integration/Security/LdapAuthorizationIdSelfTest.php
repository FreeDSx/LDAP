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

use FreeDSx\Ldap\Control\ProxyAuthorizationControl;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\PlainOptions;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

final class LdapAuthorizationIdSelfTest extends ServerTestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            ['--sasl'],
        );
    }

    public function test_a_user_bound_by_dn_may_name_itself_by_username(): void
    {
        $this->ldapClient()->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            'dn:' . self::USER_DN,
            $this->whoamiAs('u:user'),
        );
    }

    public function test_a_user_may_name_itself_by_username_in_another_case(): void
    {
        $this->ldapClient()->bind(
            'user',
            self::PASSWORD,
        );

        self::assertSame(
            'dn:' . self::USER_DN,
            $this->whoamiAs('u:USER'),
        );
    }

    public function test_naming_another_user_by_username_still_needs_the_proxy_grant(): void
    {
        $this->ldapClient()->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->whoamiAs('u:other');
    }

    public function test_a_sasl_login_by_dn_may_name_itself_by_username(): void
    {
        $this->ldapClient()->bindSasl(
            (new PlainOptions())
                ->setUsername(self::USER_DN)
                ->setPassword(self::PASSWORD)
                ->setAuthzId('u:user'),
            MechanismName::PLAIN,
        );

        self::assertSame(
            'dn:' . self::USER_DN,
            $this->ldapClient()->whoami(),
        );
    }

    private function whoamiAs(string $authzId): ?string
    {
        $response = $this->ldapClient()->sendAndReceive(
            Operations::whoami(),
            ProxyAuthorizationControl::unparsed(
                $authzId,
                true,
            ),
        )->getResponse();
        self::assertInstanceOf(
            ExtendedResponse::class,
            $response,
        );

        return $response->getValue();
    }
}
