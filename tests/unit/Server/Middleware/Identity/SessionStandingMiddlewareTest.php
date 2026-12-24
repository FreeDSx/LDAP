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

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\SessionEndedException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SessionEndedReason;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\Token\EntryPin;
use FreeDSx\Ldap\Server\Middleware\Identity\SessionStandingMiddleware;
use FreeDSx\Ldap\Server\Session\SessionStanding;
use FreeDSx\Ldap\Server\Session\SessionStandingInterface;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Middleware\RecordingMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class SessionStandingMiddlewareTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const RENAMED_DN = 'cn=renamed,dc=foo,dc=bar';

    private ServerAuthorization $authorization;

    private SessionStandingInterface&MockObject $standings;

    private RecordingLogger $logger;

    private RecordingMiddlewareHandler $next;

    private FrozenClock $clock;

    private SessionStandingMiddleware $subject;

    protected function setUp(): void
    {
        $this->authorization = new ServerAuthorization(TestServerOptions::defaults());
        $this->standings = $this->createMock(SessionStandingInterface::class);
        $this->logger = new RecordingLogger();
        $this->next = new RecordingMiddlewareHandler(new CallLog());
        $this->clock = FrozenClock::fromString('2026-05-20T12:00:00Z');
        $this->subject = new SessionStandingMiddleware(
            $this->authorization,
            $this->standings,
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
            $this->clock,
        );
    }

    public function test_a_search_soon_after_a_check_is_not_checked_again(): void
    {
        $this->authorization->setToken(BindToken::fromDn(self::USER_DN));
        $this->standings
            ->expects(self::once())
            ->method('standingOf')
            ->willReturn(SessionStanding::current());

        $this->process(Operations::search(Filters::present('objectClass')));
        $this->clock->setTo(new DateTimeImmutable('2026-05-20T12:00:04Z'));
        $this->process(Operations::compare(
            self::USER_DN,
            'cn',
            'user',
        ));
    }

    public function test_a_search_once_the_recheck_period_passes_is_checked_again(): void
    {
        $this->authorization->setToken(BindToken::fromDn(self::USER_DN));
        $this->standings
            ->expects(self::exactly(2))
            ->method('standingOf')
            ->willReturn(SessionStanding::current());

        $this->process(Operations::search(Filters::present('objectClass')));
        $this->clock->setTo(new DateTimeImmutable('2026-05-20T12:00:05Z'));
        $this->process(Operations::search(Filters::present('objectClass')));
    }

    public function test_a_write_is_checked_however_recently_the_session_was(): void
    {
        $this->authorization->setToken(BindToken::fromDn(self::USER_DN));
        $this->standings
            ->expects(self::exactly(2))
            ->method('standingOf')
            ->willReturn(SessionStanding::current());

        $this->process(Operations::search(Filters::present('objectClass')));
        $this->process(Operations::modify(
            self::USER_DN,
            Change::replace(
                'description',
                'x',
            ),
        ));
    }

    public function test_a_search_by_a_newly_bound_identity_is_checked(): void
    {
        $this->standings
            ->expects(self::exactly(2))
            ->method('standingOf')
            ->willReturn(SessionStanding::current());

        $this->authorization->setToken(BindToken::fromDn(self::USER_DN));
        $this->process(Operations::search(Filters::present('objectClass')));
        $this->authorization->setToken(BindToken::fromDn(self::USER_DN));
        $this->process(Operations::search(Filters::present('objectClass')));
    }

    public function test_a_session_whose_account_stands_runs_the_request(): void
    {
        $this->authorization->setToken(BindToken::fromDn(self::USER_DN));
        $this->standing(SessionStanding::current());

        $this->process(Operations::whoami());

        self::assertNotNull($this->next->received);
    }

    public function test_a_session_whose_account_can_no_longer_be_used_is_ended_before_the_request_runs(): void
    {
        $this->authorization->setToken(BindToken::fromDn(self::USER_DN));
        $this->standing(SessionStanding::ended(SessionEndedReason::Disabled));

        try {
            $this->process(Operations::whoami());
            self::fail('The session should have been ended.');
        } catch (SessionEndedException $e) {
            self::assertSame(
                SessionEndedReason::Disabled->diagnostic(),
                $e->getMessage(),
            );
        }
        self::assertNull($this->next->received);
    }

    public function test_a_session_whose_entry_moved_runs_the_request_as_the_new_dn(): void
    {
        $token = BindToken::fromDn(self::USER_DN);
        $token->pinToEntry(new EntryPin('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));
        $this->authorization->setToken($token);
        $this->standing(SessionStanding::moved(new Dn(self::RENAMED_DN)));

        $this->process(Operations::whoami());

        $moved = $this->authorization->getToken();
        self::assertInstanceOf(
            BindToken::class,
            $moved,
        );
        self::assertSame(
            self::RENAMED_DN,
            $moved->getResolvedDn()->toString(),
        );
        self::assertSame(
            [self::RENAMED_DN],
            $this->logger->valuesOf(
                ServerEvent::SessionIdentityMoved,
                EventContext::TARGET,
            ),
        );
        self::assertNotNull($this->next->received);
    }

    public function test_a_bind_ties_the_identity_it_decided_to_its_entry(): void
    {
        $this->authorization->setToken(BindToken::fromDn(self::RENAMED_DN));
        $decided = BindToken::fromDn(self::USER_DN);
        $this->standings
            ->expects(self::never())
            ->method('standingOf');
        $this->standings
            ->expects(self::once())
            ->method('pin')
            ->with($decided);

        $this->bindDeciding($decided);
    }

    public function test_a_bind_whose_identity_cannot_be_tied_to_its_entry_ends_the_session(): void
    {
        $this->standings
            ->method('pin')
            ->willThrowException(new StorageBusyException('busy'));

        $this->expectException(SessionEndedException::class);
        $this->expectExceptionMessage(SessionEndedReason::Unverified->diagnostic());

        $this->bindDeciding(BindToken::fromDn(self::USER_DN));
    }

    #[DataProvider('unansweredProvider')]
    public function test_a_request_with_no_response_passes_without_a_check(RequestInterface $request): void
    {
        $this->authorization->setToken(BindToken::fromDn(self::USER_DN));
        $this->standings
            ->expects(self::never())
            ->method('standingOf');

        $this->process($request);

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

    #[DataProvider('uncheckedTokenProvider')]
    public function test_a_session_with_no_bound_account_of_its_own_passes_without_a_check(TokenInterface $token): void
    {
        $this->authorization->setToken($token);
        $this->standings
            ->expects(self::never())
            ->method('standingOf');

        $this->process(Operations::whoami());

        self::assertNotNull($this->next->received);
    }

    /**
     * @return iterable<string, array{TokenInterface}>
     */
    public static function uncheckedTokenProvider(): iterable
    {
        yield 'an anonymous session' => [new AnonToken()];
        yield 'a node' => [NodeFixture::token(NodeFixture::entry())];
    }

    private function standing(SessionStanding $standing): void
    {
        $this->standings
            ->method('standingOf')
            ->willReturn($standing);
    }

    private function bindDeciding(BindToken $decided): void
    {
        $authorization = $this->authorization;

        $this->subject->process(
            new ServerRequestContext(new LdapMessageRequest(
                1,
                Operations::bind(
                    self::USER_DN,
                    'a-password',
                ),
            )),
            new class (
                $authorization,
                $decided,
            ) implements MiddlewareHandlerInterface {
                public function __construct(
                    private readonly ServerAuthorization $authorization,
                    private readonly BindToken $decided,
                ) {}

                public function handle(ServerRequestContext $context): ResponseStream
                {
                    $this->authorization->setToken($this->decided);

                    return ResponseStream::resolved(OperationOutcomeResult::succeeded());
                }
            },
        );
    }

    private function process(RequestInterface $request): void
    {
        $this->subject->process(
            new ServerRequestContext(new LdapMessageRequest(
                1,
                $request,
            )),
            $this->next,
        );
    }
}
