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

namespace Tests\Unit\FreeDSx\Ldap\Server\Middleware\RequestState;

use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Middleware\RequestState\CredentialPolicyRequestMiddleware;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use PHPUnit\Framework\TestCase;

final class CredentialPolicyRequestMiddlewareTest extends TestCase
{
    public function test_each_request_clears_the_decisions_before_it_runs(): void
    {
        $calls = [];
        $gate = $this->createMock(CredentialPolicyGateInterface::class);
        $gate
            ->expects(self::once())
            ->method('clear')
            ->willReturnCallback(static function () use (&$calls): void {
                $calls[] = 'clear';
            });
        $next = $this->createMock(MiddlewareHandlerInterface::class);
        $next
            ->method('handle')
            ->willReturnCallback(static function () use (&$calls): ResponseStream {
                $calls[] = 'next';

                return ResponseStream::resolved(OperationOutcomeResult::succeeded());
            });

        (new CredentialPolicyRequestMiddleware($gate))->process(
            new ServerRequestContext(new LdapMessageRequest(
                1,
                Operations::read('dc=foo,dc=bar'),
            )),
            $next,
        );

        self::assertSame(
            ['clear', 'next'],
            $calls,
        );
    }
}
