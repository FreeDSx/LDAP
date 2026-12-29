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

namespace Tests\Unit\FreeDSx\Ldap\Server\Operation;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolations;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Operation\WriteOperationResult;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;

final class WriteOperationResultTest extends TestCase
{
    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->logger = new RecordingLogger();
    }

    #[DataProvider('passwordChangeProvider')]
    public function test_a_modify_changing_the_password_is_logged_by_default(Change $change): void
    {
        $this->record(new ModifyRequest(
            self::USER_DN,
            Change::replace(
                'sn',
                'User',
            ),
            $change,
        ));

        self::assertSame(
            [ServerEvent::PasswordModifySuccess->value],
            $this->logger->events(),
        );
    }

    /**
     * @return iterable<string, array{Change}>
     */
    public static function passwordChangeProvider(): iterable
    {
        yield 'replacing it' => [Change::replace(
            'userPassword',
            'new-secret',
        )];
        yield 'adding a value' => [Change::add(
            'userPassword',
            'new-secret',
        )];
        yield 'deleting a value' => [Change::delete(
            'userPassword',
            'old-secret',
        )];
        yield 'removing it' => [Change::reset('userPassword')];
        yield 'spelled in another case' => [Change::replace(
            'USERPASSWORD',
            'new-secret',
        )];
    }

    public function test_a_logged_password_change_names_the_entry_and_who_changed_it(): void
    {
        $this->record(new ModifyRequest(
            self::USER_DN,
            Change::reset('userPassword'),
        ));

        self::assertSame(
            [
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
                    ServerEvent::PasswordModifySuccess,
                    EventContext::TARGET,
                ),
                $this->logger->valuesOf(
                    ServerEvent::PasswordModifySuccess,
                    EventContext::SUBJECT,
                ),
            ],
        );
    }

    #[DataProvider('otherWriteProvider')]
    public function test_a_write_that_changes_no_password_is_not_logged_by_default(RequestInterface $request): void
    {
        $this->record($request);

        self::assertSame(
            [],
            $this->logger->events(),
        );
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function otherWriteProvider(): iterable
    {
        yield 'a modify of another attribute' => [new ModifyRequest(
            self::USER_DN,
            Change::replace(
                'sn',
                'User',
            ),
        )];
        yield 'an add with a password' => [new AddRequest(Entry::fromArray(
            self::USER_DN,
            [
                'cn' => ['user'],
                'userPassword' => ['new-secret'],
            ],
        ))];
    }

    #[DataProvider('ruleProvider')]
    public function test_a_change_to_a_rule_is_logged_with_the_event_of_its_kind(
        Entry $rule,
        ServerEvent $event,
    ): void {
        $this->record(new AddRequest($rule));

        self::assertSame(
            ['a rule, by name'],
            $this->logger->valuesOf(
                $event,
                EventContext::RULE,
            ),
        );
    }

    /**
     * @return iterable<string, array{Entry, ServerEvent}>
     */
    public static function ruleProvider(): iterable
    {
        yield 'an access rule' => [
            AccessRuleFixture::deny('a rule\2c by name'),
            ServerEvent::AccessRuleChanged,
        ];
        yield 'a search limit rule' => [
            LimitRuleFixture::entry('a rule\2c by name'),
            ServerEvent::LimitRuleChanged,
        ];
    }

    private function record(RequestInterface $request): void
    {
        $result = WriteOperationResult::success(
            new LdapMessageRequest(
                1,
                $request,
            ),
            new SchemaViolations(),
        );

        $result->record(
            new OperationAuditor(new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            )),
            BindToken::fromDn(self::ADMIN_DN),
        );
    }
}
