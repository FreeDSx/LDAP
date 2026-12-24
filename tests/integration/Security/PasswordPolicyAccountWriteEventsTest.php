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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerProvider;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

/**
 * In-process integration of the account events a client's write to an account logs once it is stored.
 */
final class PasswordPolicyAccountWriteEventsTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const LOCKED = '20260520115900Z';

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->logger = new RecordingLogger();
    }

    public function test_an_administrators_unlock_is_logged_as_administrative_naming_the_administrator_and_the_stored_dn(): void
    {
        $this->send(
            $this->user(self::LOCKED),
            Operations::modify(
                strtoupper(self::USER_DN),
                Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            ),
        );

        self::assertSame(
            [
                ['administrative'],
                [[EventContext::DN => self::USER_DN]],
                [
                    [
                        EventContext::USERNAME => self::ADMIN_DN,
                        EventContext::DN => self::ADMIN_DN,
                    ],
                ],
            ],
            [
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountUnlocked,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountUnlocked,
                    EventContext::TARGET,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountUnlocked,
                    EventContext::SUBJECT,
                ),
            ],
        );
    }

    public function test_disabling_an_account_is_logged_as_a_disable(): void
    {
        $this->send(
            $this->user(),
            Operations::modify(
                self::USER_DN,
                Change::replace(
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ),
            ),
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyAccountDisabled->value],
            $this->accountEvents(),
        );
    }

    public function test_enabling_a_disabled_account_is_logged_as_an_enable(): void
    {
        $this->send(
            $this->user(PasswordPolicyOid::PERMANENT_LOCK_SENTINEL),
            Operations::modify(
                self::USER_DN,
                Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            ),
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyAccountEnabled->value],
            $this->accountEvents(),
        );
    }

    public function test_disabling_a_locked_out_account_logs_the_disable_only(): void
    {
        $this->send(
            $this->user(self::LOCKED),
            Operations::modify(
                self::USER_DN,
                Change::replace(
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ),
            ),
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyAccountDisabled->value],
            $this->accountEvents(),
        );
    }

    public function test_an_unlock_a_password_change_makes_is_logged_as_a_password_change(): void
    {
        $this->send(
            $this->user(self::LOCKED),
            Operations::modify(
                self::USER_DN,
                Change::replace(
                    'userPassword',
                    'a-new-password',
                ),
            ),
        );

        self::assertSame(
            ['password_change'],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyAccountUnlocked,
                EventContext::REASON,
            ),
        );
    }

    public function test_an_unlock_a_password_modify_makes_is_logged_as_a_password_change(): void
    {
        $this->send(
            $this->user(self::LOCKED),
            new PasswordModifyRequest(
                userIdentity: self::USER_DN,
                newPassword: 'a-new-password',
            ),
        );

        self::assertSame(
            [
                ['password_change'],
                [
                    [
                        EventContext::USERNAME => self::ADMIN_DN,
                        EventContext::DN => self::ADMIN_DN,
                    ],
                ],
            ],
            [
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountUnlocked,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyAccountUnlocked,
                    EventContext::SUBJECT,
                ),
            ],
        );
    }

    public function test_disabling_an_account_while_changing_its_password_logs_the_disable_only(): void
    {
        $this->send(
            $this->user(self::LOCKED),
            Operations::modify(
                self::USER_DN,
                Change::replace(
                    'userPassword',
                    'a-new-password',
                ),
                Change::replace(
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ),
            ),
        );

        self::assertSame(
            [ServerEvent::PasswordPolicyAccountDisabled->value],
            $this->accountEvents(),
        );
    }

    /**
     * @return array<string, array{RequestInterface}>
     */
    public static function passwordChangeProvider(): array
    {
        return [
            'a modify' => [Operations::modify(
                strtoupper(self::USER_DN),
                Change::replace(
                    'userPassword',
                    'a-new-password',
                ),
            )],
            'a password modify' => [new PasswordModifyRequest(
                userIdentity: self::USER_DN,
                newPassword: 'a-new-password',
            )],
        ];
    }

    #[DataProvider('passwordChangeProvider')]
    public function test_a_stored_password_change_warns_of_the_unreadable_history_it_dropped(RequestInterface $request): void
    {
        $this->send(
            $this->user(history: ['not-a-history-value']),
            $request,
        );

        self::assertSame(
            [[EventContext::DN => self::USER_DN]],
            $this->logger->valuesOf(
                ServerEvent::PasswordPolicyHistoryUnreadable,
                EventContext::TARGET,
            ),
        );
    }

    public function test_a_refused_password_change_does_not_warn_of_unreadable_history(): void
    {
        $refusal = null;

        try {
            $this->send(
                $this->user(history: ['not-a-history-value']),
                Operations::modify(
                    self::USER_DN,
                    Change::replace(
                        'userPassword',
                        'a-new-password',
                    ),
                    Change::add(
                        'cn',
                        'user',
                    ),
                ),
            );
        } catch (OperationException $e) {
            $refusal = $e->getCode();
        }

        self::assertSame(
            [
                ResultCode::ATTRIBUTE_OR_VALUE_EXISTS,
                [],
            ],
            [
                $refusal,
                $this->logger->valuesOf(
                    ServerEvent::PasswordPolicyHistoryUnreadable,
                    EventContext::TARGET,
                ),
            ],
        );
    }

    public function test_adding_a_disabled_account_logs_nothing(): void
    {
        $this->send(
            $this->user(),
            Operations::add(Entry::fromArray(
                'cn=added,dc=foo,dc=bar',
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ['added'],
                    'sn' => ['Added'],
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                ],
            )),
        );

        self::assertSame(
            [],
            $this->accountEvents(),
        );
    }

    public function test_unlocking_an_account_that_was_not_locked_logs_nothing(): void
    {
        $this->send(
            $this->user(),
            Operations::modify(
                self::USER_DN,
                Change::replace(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            ),
        );

        self::assertSame(
            [],
            $this->accountEvents(),
        );
    }

    /**
     * Hands the request to the handler an administrator's connection routes it to, over a store holding the user.
     */
    private function send(
        Entry $user,
        RequestInterface $request,
    ): void {
        $options = TestServerOptions::defaults()
            ->setLogger($this->logger)
            ->setAclRules(AclRules::default()->with(
                RulePresets::fullAccess(Subject::dn(self::ADMIN_DN)),
                RulePresets::accountUnlock(Subject::dn(self::ADMIN_DN)),
                RulePresets::credentialProtection(Subject::dn(self::ADMIN_DN)),
            ))
            ->setInitialSettings((new InitialSettings())->setPasswordPolicy(new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 3),
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                    maxFailure: 3,
                ),
            )));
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
            ),
            $options,
            [ClockInterface::class => FrozenClock::fromString(self::NOW)],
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
            BindToken::fromDn(self::ADMIN_DN),
        );
    }

    /**
     * @param list<string> $history
     */
    private function user(
        ?string $lock = null,
        array $history = [],
    ): Entry {
        $attributes = [
            'objectClass' => ['inetOrgPerson'],
            'cn' => ['user'],
            'sn' => ['User'],
            'userPassword' => ['12345'],
        ];

        if ($lock !== null) {
            $attributes[PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME] = [$lock];
        }
        if ($history !== []) {
            $attributes[PasswordPolicyOid::NAME_PWD_HISTORY] = $history;
        }

        return Entry::fromArray(
            self::USER_DN,
            $attributes,
        );
    }

    /**
     * @return list<string>
     */
    private function accountEvents(): array
    {
        return array_values(array_filter(
            $this->logger->events(),
            static fn(mixed $event): bool => in_array(
                $event,
                [
                    ServerEvent::PasswordPolicyAccountLocked->value,
                    ServerEvent::PasswordPolicyAccountUnlocked->value,
                    ServerEvent::PasswordPolicyAccountDisabled->value,
                    ServerEvent::PasswordPolicyAccountEnabled->value,
                ],
                true,
            ),
        ));
    }
}
