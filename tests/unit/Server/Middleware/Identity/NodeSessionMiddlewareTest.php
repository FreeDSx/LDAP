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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SessionEndedException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Logging\SessionEndedReason;
use FreeDSx\Ldap\Server\Middleware\Identity\NodeSessionMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Token\TokenRevocationInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Middleware\RecordingMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class NodeSessionMiddlewareTest extends TestCase
{
    private ServerAuthorization $authorization;

    private TokenRevocationInterface&Stub $revocation;

    private RecordingMiddlewareHandler $next;

    private NodeSessionMiddleware $subject;

    protected function setUp(): void
    {
        $this->authorization = new ServerAuthorization(TestServerOptions::defaults());
        $this->revocation = $this->createStub(TokenRevocationInterface::class);
        $this->next = new RecordingMiddlewareHandler(new CallLog());
        $this->subject = new NodeSessionMiddleware(
            $this->authorization,
            $this->revocation,
        );
    }

    public function test_a_node_still_registered_may_read(): void
    {
        $this->boundAs(NodeFixture::token(NodeFixture::entry()));
        $this->revoked(false);

        $this->subject->process(
            $this->contextFor(Operations::search(Filters::present('objectClass'))),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    #[DataProvider('writeProvider')]
    public function test_a_node_may_not_write_whatever_it_is_granted(RequestInterface $request): void
    {
        $this->boundAs(NodeFixture::token(NodeFixture::entry()));
        $this->revoked(false);

        $this->assertRefused($request);
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function writeProvider(): iterable
    {
        yield 'an add' => [Operations::add(Entry::fromArray(
            'cn=x,dc=foo,dc=bar',
            ['cn' => 'x'],
        ))];
        yield 'a modify' => [Operations::modify(
            'cn=x,dc=foo,dc=bar',
            Change::replace(
                'description',
                'x',
            ),
        )];
        yield 'a delete' => [Operations::delete('cn=x,dc=foo,dc=bar')];
        yield 'a rename' => [Operations::rename(
            'cn=x,dc=foo,dc=bar',
            'cn=y',
        )];
    }

    public function test_a_password_change_from_a_node_passes_to_where_its_target_is_authorized(): void
    {
        $this->boundAs(NodeFixture::token(NodeFixture::entry()));
        $this->revoked(false);

        $this->subject->process(
            $this->contextFor(self::passwordChange()),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    #[DataProvider('revokedRequestProvider')]
    public function test_a_request_from_a_revoked_node_ends_its_session(RequestInterface $request): void
    {
        $this->boundAs(NodeFixture::token(NodeFixture::entry()));
        $this->revoked(true);

        try {
            $this->subject->process(
                $this->contextFor($request),
                $this->next,
            );
            self::fail('The session should have ended.');
        } catch (SessionEndedException $e) {
            self::assertSame(
                SessionEndedReason::NodeRefused->diagnostic(),
                $e->getMessage(),
            );
        }
        self::assertNull($this->next->received);
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function revokedRequestProvider(): iterable
    {
        yield 'a who am i' => [Operations::whoami()];
        yield 'a password change' => [self::passwordChange()];
        yield 'a write' => [Operations::delete('cn=x,dc=foo,dc=bar')];
    }

    #[DataProvider('unansweredProvider')]
    public function test_a_request_with_no_response_passes_even_for_a_revoked_node(RequestInterface $request): void
    {
        $this->boundAs(NodeFixture::token(NodeFixture::entry()));
        $this->revoked(true);

        $this->subject->process(
            $this->contextFor($request),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function unansweredProvider(): iterable
    {
        yield 'an abandon' => [new AbandonRequest(2)];
        yield 'an unbind' => [new UnbindRequest()];
    }

    public function test_any_other_identity_may_write(): void
    {
        $this->boundAs(BindToken::fromDn('cn=user,dc=foo,dc=bar'));
        $this->revoked(true);

        $this->subject->process(
            $this->contextFor(Operations::delete('cn=x,dc=foo,dc=bar')),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    private static function passwordChange(): PasswordModifyRequest
    {
        return new PasswordModifyRequest(
            null,
            null,
            'new',
        );
    }

    private function assertRefused(RequestInterface $request): void
    {
        try {
            $this->subject->process(
                $this->contextFor($request),
                $this->next,
            );
            self::fail('The request should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }
        self::assertNull($this->next->received);
    }

    private function boundAs(TokenInterface $token): void
    {
        $this->authorization->setToken($token);
    }

    private function revoked(bool $revoked): void
    {
        $this->revocation
            ->method('isRevoked')
            ->willReturn($revoked);
    }

    private function contextFor(RequestInterface $request): ServerRequestContext
    {
        return new ServerRequestContext(new LdapMessageRequest(
            1,
            $request,
        ));
    }
}
