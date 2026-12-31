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

namespace Tests\Unit\FreeDSx\Ldap\Protocol;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OfferedSaslMechanisms;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ServerAuthorizationTest extends TestCase
{
    private SessionIdentity $identity;

    private ServerAuthorization $subject;

    protected function setUp(): void
    {
        $this->identity = new SessionIdentity();
        $this->subject = new ServerAuthorization(
            new AuthSettings(),
            $this->identity,
        );
    }

    public function test_it_should_not_be_authenticated_before_a_login(): void
    {
        self::assertFalse($this->subject->isAuthenticated());
    }

    public function test_it_should_be_authenticated_after_a_login(): void
    {
        $this->identity->setToken(BindToken::fromDn('cn=foo,dc=bar'));

        self::assertTrue($this->subject->isAuthenticated());
    }

    public function test_it_should_not_require_authentication_for_a_start_tls_request(): void
    {
        self::assertFalse($this->subject->isAuthenticationRequired(
            Operations::extended(ExtendedRequest::OID_START_TLS),
        ));
    }

    public function test_it_should_not_require_authentication_for_a_whoami_request(): void
    {
        self::assertFalse($this->subject->isAuthenticationRequired(
            Operations::extended(ExtendedRequest::OID_WHOAMI),
        ));
    }

    public function test_it_should_not_require_authentication_for_a_bind_request(): void
    {
        self::assertFalse($this->subject->isAuthenticationRequired(
            Operations::bind('foo', 'bar'),
        ));
    }

    public function test_it_should_not_require_authentication_for_an_unbind_request(): void
    {
        self::assertFalse($this->subject->isAuthenticationRequired(
            Operations::unbind(),
        ));
    }

    public function test_it_should_not_require_authentication_for_an_abandon_request(): void
    {
        self::assertFalse($this->subject->isAuthenticationRequired(
            Operations::abandon(1),
        ));
    }

    public function test_it_should_not_require_authentication_for_a_rootdse_request(): void
    {
        self::assertFalse($this->subject->isAuthenticationRequired(
            Operations::read(''),
        ));
    }

    #[DataProvider('authExpectedRequestsDataProvider')]
    public function test_it_should_require_authentication_for_all_other_operations(RequestInterface $request): void
    {
        self::assertTrue($this->subject->isAuthenticationRequired($request));
    }

    #[DataProvider('authExpectedRequestsDataProvider')]
    public function test_it_should_not_require_authentication_if_it_has_been_explicitly_disabled(RequestInterface $request): void
    {
        $this->subject = new ServerAuthorization(
            new AuthSettings(requireAuthentication: false),
            $this->identity,
        );

        self::assertFalse($this->subject->isAuthenticationRequired($request));
    }

    public function test_it_should_not_allow_anonymous_authentication_by_default(): void
    {
        self::assertFalse($this->subject->isAuthenticationTypeSupported(Operations::bindAnonymously()));
    }

    public function test_it_should_respect_the_option_for_whether_anon_binds_are_allowed(): void
    {
        $this->subject = new ServerAuthorization(
            new AuthSettings(allowAnonymous: true),
            $this->identity,
        );

        self::assertTrue($this->subject->isAuthenticationTypeSupported(Operations::bindAnonymously()));
    }

    public function test_it_should_allow_simple_bind_types(): void
    {
        self::assertTrue($this->subject->isAuthenticationTypeSupported(
            Operations::bind('foo', 'bar'),
        ));
    }

    public function test_it_should_not_allow_sasl_bind_when_no_mechanisms_are_configured(): void
    {
        self::assertFalse($this->subject->isAuthenticationTypeSupported(
            new SaslBindRequest(SaslMechanism::Plain->value),
        ));
    }

    public function test_it_should_allow_sasl_bind_when_the_mechanism_is_configured(): void
    {
        $this->subject = new ServerAuthorization(
            new AuthSettings(),
            $this->identity,
            new OfferedSaslMechanisms([SaslMechanism::Plain]),
        );

        self::assertTrue($this->subject->isAuthenticationTypeSupported(
            new SaslBindRequest(SaslMechanism::Plain->value),
        ));
    }

    public function test_it_should_not_allow_sasl_bind_for_a_mechanism_that_is_not_configured(): void
    {
        $this->subject = new ServerAuthorization(
            new AuthSettings(),
            $this->identity,
            new OfferedSaslMechanisms([SaslMechanism::Plain]),
        );

        self::assertFalse($this->subject->isAuthenticationTypeSupported(
            new SaslBindRequest(SaslMechanism::CramMd5->value),
        ));
    }

    public function test_it_should_tell_if_a_request_is_an_authentication_type(): void
    {
        self::assertTrue($this->subject->isAuthenticationRequest(Operations::bindAnonymously()));
        self::assertTrue($this->subject->isAuthenticationRequest(Operations::bind('foo', 'bar')));
    }

    #[DataProvider('authExpectedRequestsDataProvider')]
    public function test_it_should_tell_if_a_request_is_not_an_authentication_type(RequestInterface $request): void
    {
        self::assertFalse($this->subject->isAuthenticationRequest($request));
    }

    /**
     * @return array<array{RequestInterface}>
     */
    public static function authExpectedRequestsDataProvider(): array
    {
        return [
            [Operations::read('cn=bar')],
            [Operations::list(new EqualityFilter('foo', 'bar'), 'cn=foo')],
            [Operations::search(new EqualityFilter('foo', 'bar'), 'cn=foo')],
            [Operations::add(Entry::fromArray(''))],
            [Operations::delete('cn=foo')],
            [Operations::rename('cn=foo', 'cn=foo')],
            [Operations::passwordModify('', '', '')],
            [Operations::modify('cn=foo', Change::reset('foo'))],
            [Operations::compare('cn=foo', 'foo', 'bar')],
        ];
    }
}
