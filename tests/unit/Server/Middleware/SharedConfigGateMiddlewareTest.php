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

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Auth\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\SharedConfigAdoption;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Server\Middleware\SharedConfigGateMiddleware;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\StubMiddlewareHandler;

final class SharedConfigGateMiddlewareTest extends TestCase
{
    #[DataProvider('ungatedProvider')]
    public function test_a_replica_that_adopted_the_shared_configuration_passes_every_request(
        RequestInterface $request,
    ): void {
        self::assertSame(
            OperationOutcome::Succeeded,
            $this->process(
                $this->gate(new SharedConfigAdoption()),
                $request,
            )->outcome()->outcome(),
        );
    }

    #[DataProvider('exemptProvider')]
    public function test_a_gated_replica_still_lets_the_server_be_observed_or_administered(
        RequestInterface $request,
    ): void {
        self::assertSame(
            OperationOutcome::Succeeded,
            $this->process(
                $this->gate(new SharedConfigAdoption([ConfigDn::Auth->dn()])),
                $request,
            )->outcome()->outcome(),
        );
    }

    #[DataProvider('ungatedProvider')]
    public function test_a_gated_replica_answers_anything_else_unavailable(RequestInterface $request): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->process(
            $this->gate(new SharedConfigAdoption([ConfigDn::Auth->dn()])),
            $request,
        );
    }

    public function test_options_never_adopted_are_gated(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->process(
            $this->gate(null),
            Operations::read('dc=foo,dc=bar'),
        );
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function exemptProvider(): iterable
    {
        yield 'a read of the rootDSE' => [Operations::read(GeneratedEntry::RootDse->value)];
        yield 'a read of cn=monitor' => [Operations::read(GeneratedEntry::Monitor->value)];
        yield 'a read of the subschema entry' => [Operations::read(GeneratedEntry::Subschema->value)];
        yield 'a bind of the manager' => [Operations::bind(
            ConfigDn::Manager->value,
            'secret',
        )];
        yield 'a bind of a node' => [Operations::bind(
            'cn=edge1,' . ConfigDn::Nodes->value,
            'secret',
        )];
        yield 'StartTLS' => [Operations::extended(ExtendedRequest::OID_START_TLS)];
        yield 'WhoAmI' => [Operations::whoami()];
        yield 'an unbind' => [Operations::unbind()];
        yield 'an abandon' => [Operations::abandon(2)];
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function ungatedProvider(): iterable
    {
        yield 'a read of an entry' => [Operations::read('dc=foo,dc=bar')];
        yield 'a subtree search from the rootDSE' => [(new SearchRequest(Filters::present('objectClass')))
            ->base('')
            ->useSubtreeScope()];
        yield 'a bind of an ordinary entry' => [Operations::bind(
            'cn=user,dc=foo,dc=bar',
            'secret',
        )];
        yield 'an anonymous bind' => [Operations::bindAnonymously()];
        yield 'a SASL bind' => [Operations::bindSasl(mechanism: MechanismName::PLAIN)];
        yield 'a password modify' => [Operations::passwordModify(
            'cn=user,dc=foo,dc=bar',
            'old',
            'new',
        )];
    }

    private function gate(?SharedConfigAdoption $adoption): SharedConfigGateMiddleware
    {
        return new SharedConfigGateMiddleware(
            $adoption,
            new ManagerElevation(),
            new NodeElevation(
                new NodeIdentities(
                    $this->createStub(ReadEntryInterface::class),
                    new CredentialHashFloor(new PasswordHashLimits()),
                ),
                new AttributeTypeSpelling(SchemaResource::Core->load()),
            ),
        );
    }

    private function process(
        SharedConfigGateMiddleware $gate,
        RequestInterface $request,
    ): ResponseStream {
        return $gate->process(
            new ServerRequestContext(new LdapMessageRequest(
                1,
                $request,
            )),
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
        );
    }
}
