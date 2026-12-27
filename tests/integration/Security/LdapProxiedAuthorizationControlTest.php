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
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ProxyAuthorizationControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\NoticeOfDisconnectException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\PlainOptions;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\AccessOptionGroup;

/**
 * End-to-end RFC 4370 proxied authorization; the shared server grants cn=user the control for identities under ou=people.
 */
final class LdapProxiedAuthorizationControlTest extends ServerTestCase
{
    private const PROXIED_DN = 'cn=alice,ou=people,dc=foo,dc=bar';

    private const MOVED_DN = 'cn=alice,dc=foo,dc=bar';

    private const PROXYING_DN = 'cn=user,dc=foo,dc=bar';

    private const RENAMED_PROXYING_DN = 'cn=renamed-user,dc=foo,dc=bar';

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
                '--sasl',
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

    public function test_whoami_reports_the_proxied_identity(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $response = $this->ldapClient()->send(
            Operations::whoami(),
            Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::PROXIED_DN)),
        );

        self::assertNotNull($response);
        $extended = $response->getResponse();
        self::assertInstanceOf(
            ExtendedResponse::class,
            $extended,
        );
        self::assertSame(
            'dn:' . self::PROXIED_DN,
            $extended->getValue(),
        );
    }

    public function test_a_proxied_identity_spelled_with_an_alias_resolves_to_the_entry(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $response = $this->ldapClient()->send(
            Operations::whoami(),
            Controls::proxyAuthorization(AuthzId::fromString('dn:commonName=alice,ou=people,dc=foo,dc=bar')),
        );

        self::assertNotNull($response);
        $extended = $response->getResponse();
        self::assertInstanceOf(
            ExtendedResponse::class,
            $extended,
        );
        self::assertSame(
            'dn:' . self::PROXIED_DN,
            $extended->getValue(),
        );
    }

    public function test_an_upper_case_dn_prefix_names_the_proxied_identity(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $response = $this->ldapClient()->send(
            Operations::whoami(),
            ProxyAuthorizationControl::unparsed(
                'DN:' . self::PROXIED_DN,
                true,
            ),
        );

        self::assertNotNull($response);
        $extended = $response->getResponse();
        self::assertInstanceOf(
            ExtendedResponse::class,
            $extended,
        );
        self::assertSame(
            'dn:' . self::PROXIED_DN,
            $extended->getValue(),
        );
    }

    public function test_a_control_without_a_value_is_refused_with_a_protocol_error_and_the_session_continues(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        try {
            $this->ldapClient()->send(
                Operations::whoami(),
                new Control(
                    Control::OID_PROXY_AUTHORIZATION,
                    criticality: true,
                ),
            );
            self::fail('A proxied authorization control without a value should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::PROTOCOL_ERROR,
                $e->getCode(),
            );
        }

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function test_whoami_reports_the_bound_identity_without_the_control(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function test_a_proxied_search_runs_under_the_proxied_identity(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'alice'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::PROXIED_DN)),
        );

        self::assertCount(1, $entries);
        self::assertSame(
            self::PROXIED_DN,
            (string) $entries->first()?->getDn(),
        );
    }

    public function test_a_disabled_account_is_refused_as_the_proxied_identity_while_the_session_stays_bound(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $this->setProxiedDisabled(true);

        try {
            self::assertSame(
                [ResultCode::AUTHORIZATION_DENIED, ResultCode::AUTHORIZATION_DENIED, 'dn:cn=user,dc=foo,dc=bar'],
                [
                    $this->codeOf(fn() => $this->ldapClient()->read(
                        self::PROXIED_DN,
                        [],
                        Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::PROXIED_DN)),
                    )),
                    $this->codeOf(fn() => $this->ldapClient()->sendAndReceive(
                        Operations::modify(
                            self::PROXIED_DN,
                            Change::replace(
                                'description',
                                'written as a disabled account',
                            ),
                        ),
                        Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::PROXIED_DN)),
                    )),
                    $this->ldapClient()->whoami(),
                ],
            );
        } finally {
            $this->setProxiedDisabled(false);
        }
    }

    public function test_proxy_is_denied_for_a_target_outside_the_permitted_subtree(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        // dc=foo,dc=bar resolves but sits above ou=people, and is not the bound identity, so
        // neither the grant nor the authorize-as-self path applies.
        $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            Controls::proxyAuthorization(AuthzId::fromString('dn:dc=foo,dc=bar')),
        );
    }

    public function test_a_deny_for_one_identity_leaves_the_others_to_a_later_allow(): void
    {
        $this->asAdministrator(Operations::add(Entry::fromArray(
            AccessOptionGroup::UNPROXIED_DN,
            [
                'objectClass' => 'person',
                'cn' => 'unproxied',
                'sn' => 'Unproxied',
            ],
        )));
        $this->ldapClient()->bind(
            self::PROXYING_DN,
            '12345',
        );
        $actAs = fn(string $dn): ?int => $this->codeOf(fn() => $this->ldapClient()->send(
            Operations::whoami(),
            Controls::proxyAuthorization(AuthzId::fromString('dn:' . $dn)),
        ));

        try {
            self::assertSame(
                [
                    null,
                    ResultCode::AUTHORIZATION_DENIED,
                ],
                [
                    $actAs(self::PROXIED_DN),
                    $actAs(AccessOptionGroup::UNPROXIED_DN),
                ],
            );
        } finally {
            $this->asAdministrator(Operations::delete(AccessOptionGroup::UNPROXIED_DN));
        }
    }

    public function test_a_sasl_session_acting_as_an_identity_moved_out_of_its_grant_is_ended(): void
    {
        $session = $this->sessionActingAsTheProxiedIdentity();

        try {
            $this->asAdministrator(Operations::move(
                self::PROXIED_DN,
                'dc=foo,dc=bar',
            ));
            $this->assertEndedWithInvalidCredentials($session);
        } finally {
            $this->restore(
                self::MOVED_DN,
                Operations::move(
                    self::MOVED_DN,
                    'ou=people,dc=foo,dc=bar',
                ),
            );
        }
    }

    public function test_a_sasl_session_is_ended_once_its_authenticated_identity_is_renamed_out_of_the_grant(): void
    {
        $session = $this->sessionActingAsTheProxiedIdentity();

        try {
            $this->asAdministrator(Operations::rename(
                self::PROXYING_DN,
                'cn=renamed-user',
            ));
            $this->assertEndedWithInvalidCredentials($session);
        } finally {
            $this->restore(
                self::RENAMED_PROXYING_DN,
                Operations::rename(
                    self::RENAMED_PROXYING_DN,
                    'cn=user',
                ),
            );
        }
    }

    private function sessionActingAsTheProxiedIdentity(): LdapClient
    {
        $session = $this->buildClient('tcp');
        $session->bindSasl(
            (new PlainOptions())
                ->setUsername(self::PROXYING_DN)
                ->setPassword('12345')
                ->setAuthzId('dn:' . self::PROXIED_DN),
            MechanismName::PLAIN,
        );
        self::assertSame(
            'dn:' . self::PROXIED_DN,
            $session->whoami(),
        );

        return $session;
    }

    private function assertEndedWithInvalidCredentials(LdapClient $session): void
    {
        try {
            $session->whoami();
            self::fail('The session should have been ended with a notice of disconnection.');
        } catch (NoticeOfDisconnectException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
    }

    private function restore(
        string $dn,
        RequestInterface $request,
    ): void {
        $admin = $this->buildClient('tcp');
        $admin->bind(
            'cn=admin,dc=foo,dc=bar',
            '12345',
        );
        if ($admin->read($dn) !== null) {
            $admin->sendAndReceive($request);
        }
        $admin->unbind();
    }

    private function setProxiedDisabled(bool $isDisabled): void
    {
        $change = $isDisabled
            ? Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            )
            : Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);

        $this->asAdministrator(Operations::modify(
            self::PROXIED_DN,
            $change,
        ));
    }

    private function asAdministrator(RequestInterface $request): void
    {
        $admin = $this->buildClient('tcp');
        $admin->bind(
            'cn=admin,dc=foo,dc=bar',
            '12345',
        );
        $admin->sendAndReceive($request);
        $admin->unbind();
    }

    private function codeOf(Closure $operation): ?int
    {
        try {
            $operation();
        } catch (OperationException $e) {
            return $e->getCode();
        }

        return null;
    }
}
