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

namespace Tests\Unit\FreeDSx\Ldap\Server\Middleware\Outcome;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\SessionEndedException;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Logging\SessionEndedReason;
use FreeDSx\Ldap\Server\Middleware\Outcome\ConfigChangeReloadMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\Operation\OperationResult;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\StubMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Middleware\ThrowingMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\RecordingReloadRequester;

final class ConfigChangeReloadMiddlewareTest extends TestCase
{
    private RecordingReloadRequester $reloads;

    private ConfigChangeReloadMiddleware $subject;

    protected function setUp(): void
    {
        $this->reloads = new RecordingReloadRequester();
        $this->subject = new ConfigChangeReloadMiddleware(
            new ConfigSections([
                new LimitsSection(),
                new AccessSection(),
            ]),
            $this->reloads,
        );
    }

    #[DataProvider('settingChangeProvider')]
    public function test_a_stored_setting_changed_successfully_reloads_the_server(RequestInterface $request): void
    {
        $this->process(
            $request,
            OperationOutcomeResult::succeeded(),
        );

        self::assertSame(
            1,
            $this->reloads->requests,
        );
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function settingChangeProvider(): iterable
    {
        yield 'a modify of a section' => [self::limitsModify()];
        yield 'an add of an access rule' => [Operations::add(AccessRuleFixture::deny('a rule'))];
        yield 'a modify of an access rule' => [Operations::modify(
            AccessRuleFixture::dn('a rule'),
            Change::replace(
                RuleAttributes::ORDER,
                '5',
            ),
        )];
        yield 'a delete of an access rule' => [Operations::delete(AccessRuleFixture::dn('a rule'))];
        yield 'an add of a search limit rule' => [Operations::add(LimitRuleFixture::entry('a rule'))];
    }

    public function test_a_stored_setting_change_whose_answer_fails_to_write_still_reloads_the_server(): void
    {
        $failure = new ConnectionException('The client went away.');

        try {
            $this->subject->process(
                $this->contextFor(self::limitsModify()),
                new ThrowingMiddlewareHandler($failure),
            );
            self::fail('The failure to answer should have been rethrown.');
        } catch (ConnectionException $e) {
            self::assertSame(
                [$failure, 1],
                [$e, $this->reloads->requests],
            );
        }
    }

    public function test_a_stored_setting_change_from_a_session_that_ended_does_not_reload_the_server(): void
    {
        $ended = new SessionEndedException(SessionEndedReason::NodeRefused);

        try {
            $this->subject->process(
                $this->contextFor(self::limitsModify()),
                new ThrowingMiddlewareHandler($ended),
            );
            self::fail('The end of the session should have been rethrown.');
        } catch (SessionEndedException $e) {
            self::assertSame(
                [$ended, 0],
                [$e, $this->reloads->requests],
            );
        }
    }

    #[DataProvider('noReloadProvider')]
    public function test_nothing_else_reloads_the_server(
        RequestInterface $request,
        OperationResult $outcome,
    ): void {
        $this->process(
            $request,
            $outcome,
        );

        self::assertSame(
            0,
            $this->reloads->requests,
        );
    }

    /**
     * @return iterable<string, array{RequestInterface, OperationResult}>
     */
    public static function noReloadProvider(): iterable
    {
        yield 'a refused change to a stored setting' => [
            self::limitsModify(),
            OperationOutcomeResult::failed(ResultCode::CONSTRAINT_VIOLATION),
        ];
        yield 'a change to another entry' => [
            Operations::modify(
                'cn=user,dc=foo,dc=bar',
                Change::replace(
                    'description',
                    'changed',
                ),
            ),
            OperationOutcomeResult::succeeded(),
        ];
        yield 'an add of another entry' => [
            Operations::add(Entry::create('cn=user,dc=foo,dc=bar')),
            OperationOutcomeResult::succeeded(),
        ];
        yield 'a delete of another entry' => [
            Operations::delete('cn=user,dc=foo,dc=bar'),
            OperationOutcomeResult::succeeded(),
        ];
        yield 'a read of a stored setting' => [
            Operations::read(ConfigDn::Limits->value),
            OperationOutcomeResult::succeeded(),
        ];
    }

    private function process(
        RequestInterface $request,
        OperationResult $outcome,
    ): void {
        $this->subject->process(
            $this->contextFor($request),
            new StubMiddlewareHandler($outcome),
        );
    }

    private function contextFor(RequestInterface $request): ServerRequestContext
    {
        return new ServerRequestContext(new LdapMessageRequest(
            1,
            $request,
        ));
    }

    private static function limitsModify(): RequestInterface
    {
        return Operations::modify(
            ConfigDn::Limits->value,
            Change::replace(
                'freeDSxLimitSize',
                '2',
            ),
        );
    }
}
