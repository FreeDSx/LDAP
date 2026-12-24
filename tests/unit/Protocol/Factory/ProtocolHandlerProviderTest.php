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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Factory;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\PagingControl;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Factory\HandlerContext;
use FreeDSx\Ldap\Protocol\Factory\HandlerId;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerFactoryMap;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerProvider;
use FreeDSx\Ldap\Protocol\Factory\ServerProtocolHandlerFactory;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\Queue\Budget\IdentityShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\Queue\ConnectionControl;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerCompareHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Write\ServerDispatchHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerPagingHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerPasswordModifyHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated\ServerRootDseHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSearchHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerStartTlsHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated\ServerSubschemaHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSyncHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerUnbindHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerUnsupportedExtendedHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerWhoAmIHandler;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\Paging\PagingSessions;
use FreeDSx\Ldap\Server\Token\BindToken;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ProtocolHandlerProviderTest extends TestCase
{
    use ServerContainerTrait;

    private ProtocolHandlerProvider $subject;

    protected function setUp(): void
    {
        $container = Container::forServer(TestServerOptions::defaults());

        $this->subject = new ProtocolHandlerProvider(
            routeResolver: $container->get(ServerProtocolHandlerFactory::class),
            factories: $container->get(ProtocolHandlerFactoryMap::class),
            context: $this->handlerContext(),
        );
    }

    public function test_it_should_get_a_password_modify_handler(): void
    {
        self::assertInstanceOf(
            ServerPasswordModifyHandler::class,
            $this->handlerFor(Operations::extended(ExtendedRequest::OID_PWD_MODIFY)),
        );
    }

    public function test_a_password_modify_handler_decodes_any_request_when_the_element_limit_is_off(): void
    {
        $options = TestServerOptions::defaults();
        $options->getNetworkConfig()->setMaxRequestElements(0);
        $container = Container::forServer($options);
        $handler = (new ProtocolHandlerProvider(
            routeResolver: $container->get(ServerProtocolHandlerFactory::class),
            factories: $container->get(ProtocolHandlerFactoryMap::class),
            context: $this->handlerContext(),
        ))->get(new ServerRequestContext(new LdapMessageRequest(
            1,
            Operations::extended(ExtendedRequest::OID_PWD_MODIFY),
        )));

        $messages = [...$handler->handleRequest(
            new LdapMessageRequest(
                1,
                new ExtendedRequest(
                    ExtendedRequest::OID_PWD_MODIFY,
                    (new LdapEncoder())->encode(Asn1::sequence(
                        Asn1::context(
                            1,
                            Asn1::octetString('12345'),
                        ),
                        Asn1::context(
                            2,
                            Asn1::octetString('newpass'),
                        ),
                    )),
                ),
            ),
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
        )->messages];
        $response = $messages[0]->getResponse();

        self::assertInstanceOf(
            LdapResult::class,
            $response,
        );
        self::assertNotSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $response->getResultCode(),
        );
    }

    public function test_it_should_get_a_start_tls_handler(): void
    {
        self::assertInstanceOf(
            ServerStartTlsHandler::class,
            $this->handlerFor(Operations::extended(ExtendedRequest::OID_START_TLS)),
        );
    }

    public function test_it_should_get_a_whoami_handler(): void
    {
        self::assertInstanceOf(
            ServerWhoAmIHandler::class,
            $this->handlerFor(Operations::whoami()),
        );
    }

    public function test_it_should_get_a_search_handler(): void
    {
        self::assertInstanceOf(
            ServerSearchHandler::class,
            $this->handlerFor(Operations::list(
                new EqualityFilter(
                    'foo',
                    'bar',
                ),
                'cn=foo',
            )),
        );
    }

    public function test_it_should_get_a_paging_handler_when_a_paging_control_is_present(): void
    {
        self::assertInstanceOf(
            ServerPagingHandler::class,
            $this->handlerFor(
                Operations::list(
                    new EqualityFilter(
                        'foo',
                        'bar',
                    ),
                    'cn=foo',
                ),
                new PagingControl(10),
            ),
        );
    }

    public function test_it_should_get_a_root_dse_handler(): void
    {
        self::assertInstanceOf(
            ServerRootDseHandler::class,
            $this->handlerFor(Operations::read('')),
        );
    }

    public function test_it_should_get_a_subschema_handler(): void
    {
        self::assertInstanceOf(
            ServerSubschemaHandler::class,
            $this->handlerFor(Operations::read('cn=Subschema')),
        );
    }

    public function test_it_should_get_the_unsupported_extended_handler_for_an_unknown_oid(): void
    {
        self::assertInstanceOf(
            ServerUnsupportedExtendedHandler::class,
            $this->handlerFor(Operations::extended('1.2.3.4.5.6.7.8.9')),
        );
    }

    public function test_it_should_get_an_unbind_handler(): void
    {
        self::assertInstanceOf(
            ServerUnbindHandler::class,
            $this->handlerFor(Operations::unbind()),
        );
    }

    public function test_it_should_get_the_dispatch_handler_for_common_requests(): void
    {
        self::assertInstanceOf(
            ServerDispatchHandler::class,
            $this->handlerFor(Operations::delete('cn=foo')),
        );
        self::assertInstanceOf(
            ServerDispatchHandler::class,
            $this->handlerFor(Operations::add(Entry::fromArray('cn=foo'))),
        );
        self::assertInstanceOf(
            ServerDispatchHandler::class,
            $this->handlerFor(Operations::modify('cn=foo')),
        );
        self::assertInstanceOf(
            ServerDispatchHandler::class,
            $this->handlerFor(Operations::move(
                'cn=foo',
                'foo=bar',
            )),
        );
        self::assertInstanceOf(
            ServerDispatchHandler::class,
            $this->handlerFor(Operations::rename(
                'cn=foo',
                'cn=foo',
            )),
        );
    }

    public function test_it_should_get_the_compare_handler_for_a_compare_request(): void
    {
        self::assertInstanceOf(
            ServerCompareHandler::class,
            $this->handlerFor(Operations::compare(
                'cn=foo',
                'foo',
                'bar',
            )),
        );
    }

    public function test_the_request_context_is_passed_to_the_factory_of_its_route(): void
    {
        $seen = null;
        $handler = $this->createStub(ServerProtocolHandlerInterface::class);
        $subject = new ProtocolHandlerProvider(
            routeResolver: Container::forServer(TestServerOptions::defaults())->get(ServerProtocolHandlerFactory::class),
            factories: new ProtocolHandlerFactoryMap([
                HandlerId::WhoAmI->value => static function (
                    HandlerContext $context,
                    ServerRequestContext $request,
                ) use (
                    &$seen,
                    $handler,
                ): ServerProtocolHandlerInterface {
                    $seen = $request;

                    return $handler;
                },
            ]),
            context: $this->handlerContext(),
        );
        $request = new ServerRequestContext(new LdapMessageRequest(
            1,
            Operations::whoami(),
        ));

        $subject->get($request);

        self::assertSame(
            $request,
            $seen,
        );
    }

    /**
     * @return array<array{HandlerId}>
     */
    public static function handlerIdProvider(): array
    {
        return array_map(
            static fn(HandlerId $handlerId): array => [$handlerId],
            array_values(array_filter(
                HandlerId::cases(),
                static fn(HandlerId $handlerId): bool => $handlerId !== HandlerId::Sync,
            )),
        );
    }

    public function test_the_sync_route_is_built_on_a_provider(): void
    {
        self::assertInstanceOf(
            ServerSyncHandler::class,
            Container::forServer(TestServerOptions::provider())->get(ProtocolHandlerFactoryMap::class)->make(
                HandlerId::Sync,
                $this->handlerContext(),
                $this->requestContext(),
            ),
        );
    }

    public function test_the_sync_route_is_built_only_on_a_provider(): void
    {
        self::expectException(RuntimeException::class);

        Container::forServer(TestServerOptions::defaults())->get(ProtocolHandlerFactoryMap::class)->make(
            HandlerId::Sync,
            $this->handlerContext(),
            $this->requestContext(),
        );
    }

    #[DataProvider('handlerIdProvider')]
    public function test_every_route_has_a_registered_factory(HandlerId $handlerId): void
    {
        $container = Container::forServer(TestServerOptions::defaults());

        self::assertInstanceOf(
            ServerProtocolHandlerInterface::class,
            $container->get(ProtocolHandlerFactoryMap::class)->make(
                $handlerId,
                $this->handlerContext(),
                $this->requestContext(),
            ),
        );
    }

    private function handlerFor(
        RequestInterface $request,
        Control ...$controls,
    ): ServerProtocolHandlerInterface {
        return $this->subject->get(new ServerRequestContext(new LdapMessageRequest(
            1,
            $request,
            ...$controls,
        )));
    }

    private function requestContext(): ServerRequestContext
    {
        return new ServerRequestContext(new LdapMessageRequest(
            1,
            Operations::read('dc=foo,dc=bar'),
        ));
    }

    private function handlerContext(): HandlerContext
    {
        $budget = new RequestBudget();
        $share = new IdentityShare(
            new ServerAuthorization(new AuthSettings()),
            0,
        );

        return new HandlerContext(
            connection: $this->createMock(ConnectionControl::class),
            eventLogger: new EventLogger(null),
            pagingSessions: new PagingSessions(),
            heldResponses: new HeldResponses(
                $budget,
                0,
                $share,
                new HeldRequests(
                    $budget,
                    0,
                    $share,
                ),
            ),
            writeHandler: $this->createMock(WriteHandlerInterface::class),
            accountChanges: new AccountChangeReporter(new EventLogger(null)),
            changeGuard: $this->fromConnectionScope(PasswordPolicyChangeGuard::class),
            replicationConfidentiality: $this->fromConnectionScope(ReplicationConfidentiality::class),
        );
    }
}
