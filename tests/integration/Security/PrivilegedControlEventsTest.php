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

namespace Tests\Integration\FreeDSx\Ldap\Security;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\Access\OperationAuthorizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Middleware\RecordingMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class PrivilegedControlEventsTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->logger = new RecordingLogger();
    }

    public function test_a_non_critical_control_the_identity_may_not_use_is_logged_as_ignored(): void
    {
        $this->authorizeOwnModify(Controls::relaxRules(false));

        self::assertSame(
            [
                ['ignored'],
                [
                    [
                        EventContext::USERNAME => self::USER_DN,
                        EventContext::DN => self::USER_DN,
                    ],
                ],
            ],
            [
                $this->logger->valuesOf(
                    ServerEvent::ControlAuthorizationDenied,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::ControlAuthorizationDenied,
                    EventContext::SUBJECT,
                ),
            ],
        );
    }

    public function test_a_critical_control_the_identity_may_not_use_is_logged_as_refused(): void
    {
        try {
            $this->authorizeOwnModify(Controls::relaxRules());
            self::fail('Expected an OperationException.');
        } catch (OperationException) {
            self::assertSame(
                [
                    ['refused'],
                    [
                        [
                            EventContext::USERNAME => self::USER_DN,
                            EventContext::DN => self::USER_DN,
                        ],
                    ],
                ],
                [
                    $this->logger->valuesOf(
                        ServerEvent::ControlAuthorizationDenied,
                        EventContext::REASON,
                    ),
                    $this->logger->valuesOf(
                        ServerEvent::ControlAuthorizationDenied,
                        EventContext::SUBJECT,
                    ),
                ],
            );
        }
    }

    public function test_a_sync_control_on_a_server_that_is_not_a_sync_provider_is_not_logged_as_denied(): void
    {
        $this->fromConnectionScope(OperationAuthorizationMiddleware::class)->process(
            new ServerRequestContext(
                new LdapMessageRequest(
                    1,
                    Operations::list(
                        Filters::present('objectClass'),
                        'dc=foo,dc=bar',
                    ),
                    Controls::syncRequest()->setCriticality(false),
                ),
                BindToken::fromDn(self::USER_DN),
            ),
            new RecordingMiddlewareHandler(new CallLog()),
        );

        self::assertSame(
            [],
            $this->logger->valuesOf(
                ServerEvent::ControlAuthorizationDenied,
                EventContext::REASON,
            ),
        );
    }

    protected function makeServerOptions(): ServerOptions
    {
        $options = TestServerOptions::defaults()->setLogger($this->logger);
        TestServerOptions::addRules(
            $options,
            AccessRule::allow(
                'own description',
                10,
                [AccessRight::Modify],
            )
                ->to(AccessSubject::self())
                ->on(AccessTarget::everyEntry())
                ->forAttributes('description'),
        );

        return $options;
    }

    private function authorizeOwnModify(Control $control): void
    {
        $this->fromConnectionScope(OperationAuthorizationMiddleware::class)->process(
            new ServerRequestContext(
                new LdapMessageRequest(
                    1,
                    Operations::modify(
                        self::USER_DN,
                        Change::replace(
                            'description',
                            'mine',
                        ),
                    ),
                    $control,
                ),
                BindToken::fromDn(self::USER_DN),
            ),
            new RecordingMiddlewareHandler(new CallLog()),
        );
    }
}
