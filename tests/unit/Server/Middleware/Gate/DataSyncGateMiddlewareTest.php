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

namespace Tests\Unit\FreeDSx\Ldap\Server\Middleware\Gate;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AnonBindRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Middleware\Gate\DataSyncGateMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\StubMiddlewareHandler;

final class DataSyncGateMiddlewareTest extends TestCase
{
    #[DataProvider('gatedProvider')]
    public function test_a_replica_whose_data_sync_is_not_ready_answers_unavailable(
        RequestInterface $request,
        bool $assumesIdentity = false,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->process(
            false,
            $request,
            $assumesIdentity,
        );
    }

    #[DataProvider('gatedProvider')]
    public function test_a_replica_whose_data_sync_is_ready_passes_the_request(
        RequestInterface $request,
        bool $assumesIdentity = false,
    ): void {
        self::assertSame(
            OperationOutcome::Succeeded,
            $this->process(
                true,
                $request,
                $assumesIdentity,
            )->outcome()->outcome(),
        );
    }

    #[DataProvider('exemptProvider')]
    public function test_a_replica_whose_data_sync_is_not_ready_passes_what_it_does_not_gate(
        RequestInterface $request,
        bool $assumesIdentity = false,
    ): void {
        self::assertSame(
            OperationOutcome::Succeeded,
            $this->process(
                false,
                $request,
                $assumesIdentity,
            )->outcome()->outcome(),
        );
    }

    /**
     * @return iterable<string, array{0: RequestInterface, 1?: bool}>
     */
    public static function gatedProvider(): iterable
    {
        yield 'a bind of an ordinary entry' => [Operations::bind(
            'cn=user,dc=foo,dc=bar',
            'secret',
        )];
        yield 'a SASL bind' => [Operations::bindSasl(mechanism: MechanismName::PLAIN)];
        yield 'a SASL EXTERNAL bind' => [Operations::bindSasl(mechanism: MechanismName::EXTERNAL)];
        yield 'a read assuming another identity' => [
            Operations::read('dc=foo,dc=bar'),
            true,
        ];
        yield 'a bind of the manager assuming another identity' => [
            Operations::bind(
                ConfigDn::Manager->value,
                'secret',
            ),
            true,
        ];
    }

    /**
     * @return iterable<string, array{0: RequestInterface, 1?: bool}>
     */
    public static function exemptProvider(): iterable
    {
        yield 'an unbind assuming another identity' => [
            Operations::unbind(),
            true,
        ];
        yield 'an abandon assuming another identity' => [
            Operations::abandon(2),
            true,
        ];
        yield 'an anonymous bind' => [Operations::bindAnonymously()];
        yield 'an unauthenticated bind' => [new AnonBindRequest('cn=user,dc=foo,dc=bar')];
        yield 'a bind of the manager' => [Operations::bind(
            ConfigDn::Manager->value,
            'secret',
        )];
        yield 'a read of an entry' => [Operations::read('dc=foo,dc=bar')];
        yield 'a password modify' => [Operations::passwordModify(
            'cn=user,dc=foo,dc=bar',
            'old',
            'new',
        )];
    }

    private function process(
        bool $isReady,
        RequestInterface $request,
        bool $assumesIdentity = false,
    ): ResponseStream {
        $readiness = $this->createStub(DataSyncReadiness::class);
        $readiness
            ->method('isReady')
            ->willReturn($isReady);
        $controls = $assumesIdentity
            ? [new Control(
                Control::OID_PROXY_AUTHORIZATION,
                true,
            )]
            : [];
        $gate = new DataSyncGateMiddleware(
            $readiness,
            new ManagerElevation(),
        );

        return $gate->process(
            new ServerRequestContext(new LdapMessageRequest(
                1,
                $request,
                ...$controls,
            )),
            new StubMiddlewareHandler(OperationOutcomeResult::succeeded()),
        );
    }
}
