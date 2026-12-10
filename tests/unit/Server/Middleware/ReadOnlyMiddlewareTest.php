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

namespace Tests\Unit\FreeDSx\Ldap\Server\Middleware;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Response\AddResponse;
use FreeDSx\Ldap\Operation\Response\DeleteResponse;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\ModifyDnResponse;
use FreeDSx\Ldap\Operation\Response\ModifyResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\SectionSeededEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\SeededEntries;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Middleware\ReadOnlyMiddleware;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ReadOnlyMiddlewareTest extends TestCase
{
    private MiddlewareHandlerInterface&MockObject $next;

    private ConsumerConfig $consumerConfig;

    private ReadOnlyMiddleware $subject;

    protected function setUp(): void
    {
        $this->next = $this->createMock(MiddlewareHandlerInterface::class);
        $this->consumerConfig = new ConsumerConfig(
            (new ClientOptions())
                ->setServers(['primary.example.com'])
                ->setPort(389),
        );
        $this->subject = new ReadOnlyMiddleware(
            $this->consumerConfig,
            new SeededEntries([new SectionSeededEntry(new SearchLimitsSection())]),
        );
    }

    /**
     * @return array<string, array{RequestInterface, class-string<LdapResult>}>
     */
    public static function writeRequestProvider(): array
    {
        return [
            'add' => [
                Operations::add(new Entry('cn=foo,dc=example,dc=com')),
                AddResponse::class,
            ],
            'modify' => [
                Operations::modify('cn=foo,dc=example,dc=com'),
                ModifyResponse::class,
            ],
            'delete' => [
                Operations::delete('cn=foo,dc=example,dc=com'),
                DeleteResponse::class,
            ],
            'modifyDn' => [
                Operations::move('cn=foo,dc=example,dc=com', 'ou=new,dc=example,dc=com'),
                ModifyDnResponse::class,
            ],
            'passwordModify' => [
                Operations::passwordModify('cn=foo,dc=example,dc=com', 'old', 'new'),
                ExtendedResponse::class,
            ],
            // The wire form the server actually receives; the decoder never rebuilds the subclass above.
            'passwordModify decoded from the wire' => [
                new ExtendedRequest(ExtendedRequest::OID_PWD_MODIFY),
                ExtendedResponse::class,
            ],
        ];
    }

    /**
     * @param class-string<LdapResult> $expectedResponse
     */
    #[DataProvider('writeRequestProvider')]
    public function test_a_write_is_referred_to_the_primary_by_default(
        RequestInterface $request,
        string $expectedResponse,
    ): void {
        $this->next
            ->expects(self::never())
            ->method('handle');

        $stream = $this->subject->process(
            $this->context($request),
            $this->next,
        );

        self::assertSame(
            ResultCode::REFERRAL,
            $stream->outcome()->resultCode(),
        );
        self::assertSame(
            OperationOutcome::Failed,
            $stream->outcome()->outcome(),
        );

        $messages = [...$stream->messages];
        self::assertCount(
            1,
            $messages,
        );
        self::assertInstanceOf(
            LdapMessageResponse::class,
            $messages[0],
        );

        $response = $messages[0]->getResponse();
        self::assertInstanceOf(
            $expectedResponse,
            $response,
        );
        self::assertSame(
            ResultCode::REFERRAL,
            $response->getResultCode(),
        );
        self::assertCount(
            1,
            $response->getReferrals(),
        );
    }

    public function test_a_write_is_rejected_when_referral_is_disabled(): void
    {
        $this->consumerConfig->setReferWrites(false);
        $this->next
            ->expects(self::never())
            ->method('handle');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->process(
            $this->context(Operations::delete('cn=foo,dc=example,dc=com')),
            $this->next,
        );
    }

    public function test_a_modify_of_the_replicas_own_configuration_passes_through_to_the_next_handler(): void
    {
        $context = $this->context(Operations::modify(
            'cn=limits,cn=config',
            Change::replace(
                'freeDSxLimitSize',
                '2',
            ),
        ));
        $expected = ResponseStream::none(OperationOutcomeResult::succeeded());

        $this->next
            ->expects(self::once())
            ->method('handle')
            ->with($context)
            ->willReturn($expected);

        self::assertSame(
            $expected,
            $this->subject->process(
                $context,
                $this->next,
            ),
        );
    }

    public function test_a_write_beneath_the_replicas_own_configuration_is_still_referred(): void
    {
        $this->next
            ->expects(self::never())
            ->method('handle');

        self::assertSame(
            ResultCode::REFERRAL,
            $this->subject->process(
                $this->context(Operations::delete('cn=limits,cn=config')),
                $this->next,
            )->outcome()->resultCode(),
        );
    }

    public function test_a_read_passes_through_to_the_next_handler(): void
    {
        $context = $this->context(Operations::search(Filters::present('objectClass')));
        $expected = ResponseStream::none(OperationOutcomeResult::succeeded());

        $this->next
            ->expects(self::once())
            ->method('handle')
            ->with($context)
            ->willReturn($expected);

        self::assertSame(
            $expected,
            $this->subject->process($context, $this->next),
        );
    }

    private function context(RequestInterface $request): ServerRequestContext
    {
        return new ServerRequestContext(new LdapMessageRequest(
            1,
            $request,
        ));
    }
}
