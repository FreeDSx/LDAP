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

namespace Tests\Unit\FreeDSx\Ldap\Server\Middleware\Identity;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AnonBindRequest;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authenticator;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Middleware\Identity\BindMiddleware;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Middleware\RecordingMiddlewareHandler;

final class BindMiddlewareTest extends TestCase
{
    private SessionIdentity $identity;

    private Authenticator&MockObject $authenticator;

    private RecordingMiddlewareHandler $next;

    protected function setUp(): void
    {
        $this->identity = new SessionIdentity();
        $this->authenticator = $this->createMock(Authenticator::class);
        $this->next = new RecordingMiddlewareHandler(new CallLog());
    }

    public function test_a_non_bind_request_is_delegated(): void
    {
        $this->authenticator
            ->expects(self::never())
            ->method('bind');

        $this->subject()->process(
            new ServerRequestContext(new LdapMessageRequest(
                1,
                new ExtendedRequest(ExtendedRequest::OID_WHOAMI),
            )),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    #[DataProvider('bindControlProvider')]
    public function test_a_critical_control_the_bind_cannot_honor_is_refused(
        Control $control,
        bool $expectRefusal,
    ): void {
        $this->authenticator
            ->method('bind')
            ->willReturn(BindToken::fromDn('cn=user,dc=foo,dc=bar'));

        $context = new ServerRequestContext(new LdapMessageRequest(
            1,
            new SimpleBindRequest('cn=user,dc=foo,dc=bar', 'secret'),
            $control,
        ));

        if (!$expectRefusal) {
            $this->subject()->process($context, $this->next);
            self::assertInstanceOf(
                BindToken::class,
                $this->identity->getToken(),
            );

            return;
        }

        try {
            $this->subject()->process($context, $this->next);
            self::fail('The critical control should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
                $e->getCode(),
            );
        }

        self::assertInstanceOf(
            AnonToken::class,
            $this->identity->getToken(),
            'The prior identity is dropped even when the control refuses the bind (RFC 4511 §4.2.1).',
        );
    }

    /**
     * @return iterable<string, array{Control, bool}>
     */
    public static function bindControlProvider(): iterable
    {
        yield 'an unrecognized critical control' => [
            new Control('1.2.3.4.5', criticality: true),
            true,
        ];
        // A bind is not among the operations RFC 4370 §3 lists, and the control's criticality is always TRUE.
        yield 'proxied authorization, which a bind may never carry' => [
            new Control(Control::OID_PROXY_AUTHORIZATION, criticality: true),
            true,
        ];
        // Controls the dispatch route allows, which a bind is not routed through.
        yield 'a critical assertion control' => [
            new Control(Control::OID_ASSERTION, criticality: true),
            true,
        ];
        yield 'a critical pre-read control' => [
            new Control(Control::OID_PRE_READ, criticality: true),
            true,
        ];
        yield 'the password policy control, which accompanies a bind' => [
            new Control(Control::OID_PWD_POLICY, criticality: true),
            false,
        ];
        yield 'an unrecognized control that is not critical' => [
            new Control('1.2.3.4.5', criticality: false),
            false,
        ];
    }

    public function test_a_bind_carrying_the_same_control_twice_is_refused_as_a_protocol_error(): void
    {
        $context = new ServerRequestContext(new LdapMessageRequest(
            1,
            new SimpleBindRequest('cn=user,dc=foo,dc=bar', 'secret'),
            new Control(Control::OID_PWD_POLICY),
            new Control(Control::OID_PWD_POLICY),
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::PROTOCOL_ERROR);

        $this->subject()->process(
            $context,
            $this->next,
        );
    }

    public function test_a_successful_bind_stores_the_token_and_short_circuits(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $this->authenticator
            ->method('bind')
            ->willReturn($token);

        $result = $this->subject()->process(
            new ServerRequestContext(new LdapMessageRequest(
                1,
                new SimpleBindRequest('cn=user,dc=foo,dc=bar', 'secret'),
            )),
            $this->next,
        );

        self::assertSame(
            $token,
            $this->identity->getToken(),
        );
        self::assertNull(
            $this->next->received,
            'A bind must not be delegated to the rest of the pipeline.',
        );
        self::assertSame(
            OperationOutcome::Succeeded,
            $result->outcome()->outcome(),
        );
    }

    #[DataProvider('unsupportedBindProvider')]
    public function test_a_bind_whose_method_is_not_enabled_is_refused_with_the_code_for_its_kind(
        BindRequest $request,
        int $expectedCode,
    ): void {
        $this->authenticator
            ->expects(self::never())
            ->method('bind');

        try {
            $this->subject()->process(
                new ServerRequestContext(new LdapMessageRequest(
                    1,
                    $request,
                )),
                $this->next,
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                $expectedCode,
                $e->getCode(),
            );
        }
    }

    /**
     * @return iterable<string, array{BindRequest, int}>
     */
    public static function unsupportedBindProvider(): iterable
    {
        // Anonymous access and SASL are both off by default.
        yield 'an anonymous bind' => [
            new AnonBindRequest(),
            ResultCode::INAPPROPRIATE_AUTHENTICATION,
        ];
        yield 'a name with no password' => [
            new AnonBindRequest('cn=user,dc=foo,dc=bar'),
            ResultCode::UNWILLING_TO_PERFORM,
        ];
        yield 'a SASL mechanism that is not configured' => [
            new SaslBindRequest('PLAIN'),
            ResultCode::AUTH_METHOD_UNSUPPORTED,
        ];
    }

    public function test_an_anonymous_bind_is_authenticated_when_anonymous_access_is_on(): void
    {
        $this->authenticator
            ->expects(self::once())
            ->method('bind')
            ->willReturn(new AnonToken());

        $result = $this->subject(new AuthSettings(allowAnonymous: true))->process(
            new ServerRequestContext(new LdapMessageRequest(
                1,
                new AnonBindRequest(),
            )),
            $this->next,
        );

        self::assertSame(
            OperationOutcome::Succeeded,
            $result->outcome()->outcome(),
        );
    }

    #[DataProvider('unsupportedVersionProvider')]
    public function test_an_unsupported_version_is_refused_before_anything_else_the_bind_asks_for(
        LdapMessageRequest $message,
    ): void {
        $this->authenticator
            ->expects(self::never())
            ->method('bind');

        try {
            $this->subject()->process(
                new ServerRequestContext($message),
                $this->next,
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::PROTOCOL_ERROR,
                $e->getCode(),
            );
        }
    }

    /**
     * @return iterable<string, array{LdapMessageRequest}>
     */
    public static function unsupportedVersionProvider(): iterable
    {
        yield 'a simple bind, whose method is supported' => [
            new LdapMessageRequest(
                1,
                new SimpleBindRequest(
                    username: 'cn=user,dc=foo,dc=bar',
                    password: 'secret',
                    version: 2,
                ),
            ),
        ];
        // Anonymous binds are disabled by default, so the method gate would otherwise answer first.
        yield 'an anonymous bind, whose method is unsupported' => [
            new LdapMessageRequest(
                1,
                new AnonBindRequest(
                    username: '',
                    version: 2,
                ),
            ),
        ];
        yield 'a name with an empty password, which RFC 4513 refuses on its own terms' => [
            new LdapMessageRequest(
                1,
                new AnonBindRequest(
                    username: 'cn=foo,dc=foo,dc=bar',
                    version: 2,
                ),
            ),
        ];
        yield 'a bind carrying an unrecognized critical control' => [
            new LdapMessageRequest(
                1,
                new SimpleBindRequest(
                    username: 'cn=user,dc=foo,dc=bar',
                    password: 'secret',
                    version: 2,
                ),
                new Control('1.2.3.4.5', criticality: true),
            ),
        ];
    }

    public function test_a_name_with_an_empty_password_is_refused_as_unwilling_to_perform(): void
    {
        $this->authenticator
            ->expects(self::never())
            ->method('bind');

        try {
            $this->subject()->process(
                new ServerRequestContext(new LdapMessageRequest(
                    1,
                    new AnonBindRequest('cn=foo,dc=foo,dc=bar'),
                )),
                $this->next,
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }
    }

    public function test_a_failed_rebind_resets_an_authenticated_session_to_anonymous(): void
    {
        $this->identity->setToken(BindToken::fromDn('cn=admin,dc=foo,dc=bar'));
        $this->authenticator
            ->method('bind')
            ->willThrowException(new OperationException(
                'Invalid credentials.',
                ResultCode::INVALID_CREDENTIALS,
            ));

        try {
            $this->subject()->process(
                new ServerRequestContext(new LdapMessageRequest(
                    1,
                    new SimpleBindRequest('cn=user,dc=foo,dc=bar', 'wrong'),
                )),
                $this->next,
            );
            self::fail('Expected an OperationException.');
        } catch (OperationException) {
        }

        self::assertInstanceOf(
            AnonToken::class,
            $this->identity->getToken(),
            'A failed re-bind must drop the prior identity (RFC 4511 §4.2.1).',
        );
    }

    private function subject(AuthSettings $settings = new AuthSettings()): BindMiddleware
    {
        return new BindMiddleware(
            new ServerAuthorization(
                $settings,
                $this->identity,
            ),
            $this->identity,
            $this->authenticator,
            new CriticalControlValidator(),
        );
    }
}
