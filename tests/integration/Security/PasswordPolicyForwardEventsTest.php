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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerProvider;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

/**
 * In-process integration of a replica's forwarded password policy state arriving on the primary.
 */
final class PasswordPolicyForwardEventsTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const USER_UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private const REPLICA_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private FrozenClock $clock;

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->logger = new RecordingLogger();
    }

    public function test_forwarded_failures_that_lock_the_account_are_logged_as_a_lockout_naming_the_replica(): void
    {
        $this->forward(
            $this->user(),
            new ForwardPasswordPolicyStateRequest(
                self::USER_UUID,
                [
                    GeneralizedTime::parse('20260520115700Z'),
                    GeneralizedTime::parse('20260520115800Z'),
                    GeneralizedTime::parse('20260520115900Z'),
                ],
            ),
        );

        self::assertSame(
            [
                ['failures'],
                [[EventContext::DN => self::USER_DN]],
                [
                    [
                        EventContext::USERNAME => self::REPLICA_DN,
                        EventContext::DN => self::REPLICA_DN,
                    ],
                ],
            ],
            [
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountLocked,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountLocked,
                    EventContext::TARGET,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountLocked,
                    EventContext::SUBJECT,
                ),
            ],
        );
    }

    public function test_a_lapsed_lockout_a_forward_clears_is_logged_as_expired(): void
    {
        $this->forward(
            $this->user([PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => ['20260520100000Z']]),
            new ForwardPasswordPolicyStateRequest(
                self::USER_UUID,
                [GeneralizedTime::parse('20260520115900Z')],
            ),
        );

        self::assertSame(
            ['expired'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_lockout_in_force_a_forwarded_success_ends_is_logged_as_ended_by_success(): void
    {
        $this->forward(
            $this->user([
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => ['20260520115900Z'],
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME => [
                    '20260520115700Z',
                    '20260520115800Z',
                    '20260520115900Z',
                ],
            ]),
            new ForwardPasswordPolicyStateRequest(
                self::USER_UUID,
                [],
                GeneralizedTime::parse('20260520115930Z'),
            ),
        );

        self::assertSame(
            ['success'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_forward_that_leaves_the_lock_as_it_was_logs_no_account_event(): void
    {
        $this->forward(
            $this->user(),
            new ForwardPasswordPolicyStateRequest(
                self::USER_UUID,
                [GeneralizedTime::parse('20260520115900Z')],
            ),
        );

        self::assertSame(
            [
                [],
                [],
            ],
            [
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountLocked,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountUnlocked,
                    EventContext::REASON,
                ),
            ],
        );
    }

    /**
     * Hands the forward to the handler a primary's connection from the replica routes it to.
     */
    private function forward(
        Entry $user,
        ForwardPasswordPolicyStateRequest $request,
    ): void {
        $options = TestServerOptions::provider()
            ->setLogger($this->logger)
            ->setAclRules(AclRules::default())
            ->setInitialSettings((new InitialSettings())->setPasswordPolicy(new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                    maxFailure: 3,
                ),
            )));
        $node = NodeFixture::entry();
        $handlers = $this->containerFor(
            EntryFixture::inMemoryStorage(
                Entry::fromArray(
                    'dc=foo,dc=bar',
                    [
                        'objectClass' => ['domain'],
                        'dc' => ['foo'],
                    ],
                ),
                $user,
                $node,
            ),
            $options,
            [ClockInterface::class => $this->clock],
        )->forConnection(
            $this->createMock(Socket::class),
            new ConnectionContext(),
        )->get(ProtocolHandlerProvider::class);

        $message = new LdapMessageRequest(
            1,
            $request,
        );
        $handlers->get(new ServerRequestContext($message))->handleRequest(
            $message,
            NodeFixture::token($node),
        );
    }

    /**
     * @param array<string, list<string>> $extra
     */
    private function user(array $extra = []): Entry
    {
        return Entry::fromArray(
            self::USER_DN,
            [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['user'],
                'sn' => ['User'],
                'entryUUID' => [self::USER_UUID],
            ] + $extra,
        );
    }
}
