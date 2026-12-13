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

use FreeDSx\Asn1\Asn1;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Response\AddResponse;
use FreeDSx\Ldap\Operation\Response\DeleteResponse;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\ModifyDnResponse;
use FreeDSx\Ldap\Operation\Response\ModifyResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Decoder\Request\PasswordModifyRequestDecoder;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\DnBindNameResolver;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Manager\ManagerEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\SectionSeededEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\SeededEntries;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Middleware\ReadOnlyMiddleware;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyRequestReader;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyTargetResolver;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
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
        $this->subject = $this->middleware();
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function managerPasswordModifyProvider(): iterable
    {
        yield 'naming it by DN' => [new PasswordModifyRequest(
            userIdentity: ConfigDn::Manager->value,
            newPassword: 'a-new-secret',
        )];
        yield 'naming it with an authorization ID prefix' => [new PasswordModifyRequest(
            userIdentity: 'dn:cn=manager,cn=config',
            newPassword: 'a-new-secret',
        )];
        yield 'naming it with an attribute alias' => [new PasswordModifyRequest(
            userIdentity: 'commonName=manager,cn=config',
            newPassword: 'a-new-secret',
        )];
        yield 'naming no identity' => [new PasswordModifyRequest(newPassword: 'a-new-secret')];
        yield 'naming an empty identity' => [new PasswordModifyRequest(
            userIdentity: '',
            newPassword: 'a-new-secret',
        )];
        yield 'decoded from the wire' => [new ExtendedRequest(
            ExtendedRequest::OID_PWD_MODIFY,
            (new LdapEncoder())->encode(Asn1::sequence(Asn1::context(
                0,
                Asn1::octetString('dn:cn=manager,cn=config'),
            ))),
        )];
    }

    #[DataProvider('managerPasswordModifyProvider')]
    public function test_a_password_modify_the_bound_manager_aims_at_its_own_entry_passes_through(
        RequestInterface $request,
    ): void {
        $context = $this->context(
            $request,
            BindToken::fromDn(ConfigDn::Manager->value),
        );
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

    /**
     * @return iterable<string, array{RequestInterface, ?TokenInterface}>
     */
    public static function contentPasswordModifyProvider(): iterable
    {
        yield 'a user changing its own password' => [
            new PasswordModifyRequest(newPassword: 'a-new-secret'),
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
        ];
        yield 'the manager naming a user' => [
            new PasswordModifyRequest(
                userIdentity: 'cn=user,dc=foo,dc=bar',
                newPassword: 'a-new-secret',
            ),
            BindToken::fromDn(ConfigDn::Manager->value),
        ];
        yield 'an unbound client naming the manager' => [
            new PasswordModifyRequest(
                userIdentity: ConfigDn::Manager->value,
                newPassword: 'a-new-secret',
            ),
            null,
        ];
        yield 'a value that does not decode' => [
            new ExtendedRequest(
                ExtendedRequest::OID_PWD_MODIFY,
                "\x01\x02\x03",
            ),
            BindToken::fromDn(ConfigDn::Manager->value),
        ];
    }

    #[DataProvider('contentPasswordModifyProvider')]
    public function test_a_password_modify_not_aimed_at_a_seeded_entry_is_referred(
        RequestInterface $request,
        ?TokenInterface $token,
    ): void {
        $this->next
            ->expects(self::never())
            ->method('handle');

        self::assertSame(
            ResultCode::REFERRAL,
            $this->subject->process(
                $this->context(
                    $request,
                    $token,
                ),
                $this->next,
            )->outcome()->resultCode(),
        );
    }

    public function test_a_write_is_rejected_when_referral_is_not_allowed_even_though_the_replica_refers(): void
    {
        $this->next
            ->expects(self::never())
            ->method('handle');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->middleware(mayRefer: false)->process(
            $this->context(Operations::delete('cn=foo,dc=example,dc=com')),
            $this->next,
        );
    }

    public function test_the_replicas_manager_changing_its_own_password_passes_through_to_the_next_handler(): void
    {
        $context = $this->context(Operations::modify(
            ConfigDn::Manager->value,
            Change::replace(
                'userPassword',
                'a-new-secret',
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
            ConfigDn::Limits->value,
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
                $this->context(Operations::delete(ConfigDn::Limits->value)),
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

    private function context(
        RequestInterface $request,
        ?TokenInterface $token = null,
    ): ServerRequestContext {
        return new ServerRequestContext(
            new LdapMessageRequest(
                1,
                $request,
            ),
            $token,
        );
    }

    private function middleware(bool $mayRefer = true): ReadOnlyMiddleware
    {
        $entries = [
            Entry::fromArray(
                ConfigDn::Manager->value,
                ['cn' => ['manager']],
            ),
            Entry::fromArray(
                'cn=user,dc=foo,dc=bar',
                ['cn' => ['user']],
            ),
        ];
        $backend = $this->createStub(ReadBackendInterface::class);
        $backend
            ->method('get')
            ->willReturnCallback(static function (Dn $dn) use ($entries): ?Entry {
                foreach ($entries as $entry) {
                    if ($entry->getDn()->equals($dn)) {
                        return $entry;
                    }
                }

                return null;
            });

        return new ReadOnlyMiddleware(
            $this->consumerConfig,
            new SeededEntries([
                new SectionSeededEntry(new SearchLimitsSection()),
                new ManagerEntry(),
            ]),
            new PasswordModifyRequestReader(
                new PasswordModifyRequestDecoder(),
                null,
            ),
            new PasswordModifyTargetResolver(
                $backend,
                new DnBindNameResolver(new AttributeTypeSpelling(SchemaResource::Core->load())),
            ),
            $mayRefer,
        );
    }
}
