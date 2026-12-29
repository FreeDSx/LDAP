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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;

use function array_values;

/**
 * Serves search limit rules the manager changes, over more entries than each rule lets a search return.
 */
abstract class SearchLimitRulesTestCase extends ServerTestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const GROUP_DN = 'cn=limited,dc=foo,dc=bar';

    private const CONFIGURED_RULE = 'authenticated-lookthrough';

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    public function test_a_rule_added_changed_and_deleted_applies_to_the_next_connection(): void
    {
        $this->startServer();
        $alreadyOpen = $this->openConnection(self::USER_DN);
        $results = ['before' => $this->searchResultOf(self::USER_DN)];

        $this->addRule(LimitRuleFixture::entry('a rule'));
        $results['added'] = $this->searchResultOf(self::USER_DN);
        $results['already open'] = self::searchResult($alreadyOpen);

        $this->changeSize('0');
        $results['lifted'] = $this->searchResultOf(self::USER_DN);

        $this->changeSize('3');
        $results['lowered'] = $this->searchResultOf(self::USER_DN);

        $this->asManager(static fn(LdapClient $manager) => $manager->delete(LimitRuleFixture::dn('a rule')));
        $this->waitForReload();
        $results['deleted'] = $this->searchResultOf(self::USER_DN);

        self::assertSame(
            [
                'before' => ResultCode::SUCCESS,
                'added' => ResultCode::SIZE_LIMIT_EXCEEDED,
                'already open' => ResultCode::SUCCESS,
                'lifted' => ResultCode::SUCCESS,
                'lowered' => ResultCode::SIZE_LIMIT_EXCEEDED,
                'deleted' => ResultCode::SUCCESS,
            ],
            $results,
        );
    }

    public function test_only_the_lowest_order_that_matches_applies_and_a_cap_it_leaves_out_is_the_server_wide_one(): void
    {
        $this->startServer('--max-search-size=3');
        $this->addRule(LimitRuleFixture::entry(
            'everyone',
            [
                RuleAttributes::ORDER => ['20'],
                LimitRuleFixture::SIZE => ['0'],
            ],
        ));
        $this->addRule(LimitRuleFixture::entry(
            'the user',
            [
                RuleAttributes::ORDER => ['10'],
                RuleSubjectAttributes::IDENTITY => [],
                RuleSubjectAttributes::USER => [self::USER_DN],
                LimitRuleFixture::SIZE => [],
                'freeDSxLimitTime' => ['30'],
            ],
        ));

        self::assertSame(
            [
                'the user' => ResultCode::SIZE_LIMIT_EXCEEDED,
                'everyone else' => ResultCode::SUCCESS,
            ],
            [
                'the user' => $this->searchResultOf(self::USER_DN),
                'everyone else' => $this->searchResultOf(self::ADMIN_DN),
            ],
        );
    }

    /**
     * @param array<string, list<string>> $subject
     */
    #[DataProvider('subjectProvider')]
    public function test_a_rule_applies_only_to_who_it_is_for(
        array $subject,
        ?string $limitedDn,
    ): void {
        $this->startServer('--allow-anonymous-writes');
        $this->asManager(static fn(LdapClient $manager) => $manager->create(Entry::fromArray(
            self::GROUP_DN,
            [
                'objectClass' => 'groupOfNames',
                'member' => self::USER_DN,
            ],
        )));
        $this->addRule(LimitRuleFixture::entry(
            'a rule',
            $subject,
        ));

        self::assertSame(
            [
                'who it is for' => ResultCode::SIZE_LIMIT_EXCEEDED,
                'an administrator' => ResultCode::SUCCESS,
            ],
            [
                'who it is for' => $this->searchResultOf($limitedDn),
                'an administrator' => $this->searchResultOf(self::ADMIN_DN),
            ],
        );
    }

    /**
     * @return iterable<string, array{array<string, list<string>>, ?string}>
     */
    public static function subjectProvider(): iterable
    {
        yield 'the members of a group' => [
            [
                RuleSubjectAttributes::IDENTITY => [],
                RuleSubjectAttributes::GROUP => [self::GROUP_DN],
            ],
            self::USER_DN,
        ];
        yield 'an anonymous session' => [
            [RuleSubjectAttributes::IDENTITY => ['anonymous']],
            null,
        ];
    }

    public function test_the_rules_are_served_after_a_restart(): void
    {
        $this->startServer();
        $this->addRule(LimitRuleFixture::entry('a rule'));

        $this->startServer('--keep-db');

        self::assertSame(
            ResultCode::SIZE_LIMIT_EXCEEDED,
            $this->searchResultOf(self::USER_DN),
        );
    }

    public function test_a_configured_rule_is_stored_once_and_stays_deleted_after_a_restart(): void
    {
        $configured = '--' . self::CONFIGURED_RULE . '=1000';
        $this->startServer($configured);
        $isStored = $this->isStored(self::CONFIGURED_RULE);
        $this->asManager(
            static fn(LdapClient $manager) => $manager->delete(LimitRuleFixture::dn(self::CONFIGURED_RULE)),
        );

        $this->startServer(
            $configured,
            '--keep-db',
        );

        self::assertSame(
            [true, false],
            [
                $isStored,
                $this->isStored(self::CONFIGURED_RULE),
            ],
        );
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('unusableRuleProvider')]
    public function test_a_rule_the_server_could_not_hold_to_is_refused(array $attributes): void
    {
        $this->startServer();
        $refusedCode = self::resultOf(fn() => $this->asManager(
            static fn(LdapClient $manager) => $manager->create(LimitRuleFixture::entry(
                'unusable',
                $attributes,
            )),
        ));

        self::assertSame(
            [ResultCode::CONSTRAINT_VIOLATION, false],
            [
                $refusedCode,
                $this->isStored('unusable'),
            ],
        );
    }

    /**
     * @return iterable<string, array{array<string, list<string>>}>
     */
    public static function unusableRuleProvider(): iterable
    {
        yield 'no limit' => [[LimitRuleFixture::SIZE => []]];
        yield 'for self' => [[RuleSubjectAttributes::IDENTITY => ['self']]];
    }

    public function test_an_administrator_can_neither_read_nor_add_a_rule(): void
    {
        $this->startServer();
        $this->addRule(LimitRuleFixture::entry('a rule'));
        $admin = $this->openConnection(self::ADMIN_DN);

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ],
            [
                self::resultOf(static fn() => $admin->readOrFail(LimitRuleFixture::dn('a rule'))),
                self::resultOf(static fn() => $admin->create(LimitRuleFixture::entry('another'))),
            ],
        );
    }

    public function test_a_change_to_a_rule_is_logged_with_its_name(): void
    {
        $this->startServer();

        $this->asManager(static fn(LdapClient $manager) => $manager->create(LimitRuleFixture::entry('a rule')));

        self::assertStringContainsString(
            "rule='a rule'",
            $this->waitForServerOutput(ServerEvent::LimitRuleChanged->messageTemplate()),
        );
    }

    /**
     * The runner and storage the server is started with.
     *
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    private function startServer(string ...$extraArgs): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--manager',
                '--log',
                '--seed-entries=5',
                ...array_values($extraArgs),
            ],
        );
    }

    private function addRule(Entry $rule): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create($rule));
        $this->waitForReload();
    }

    private function changeSize(string $size): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            LimitRuleFixture::dn('a rule'),
            Change::replace(
                LimitRuleFixture::SIZE,
                $size,
            ),
        )));
        $this->waitForReload();
    }

    private function waitForReload(): void
    {
        $this->waitForServerOutput('Server configuration reloaded');
    }

    private function isStored(string $rule): bool
    {
        return $this->asManager(
            static fn(LdapClient $manager): bool => $manager->read(LimitRuleFixture::dn($rule)) !== null,
        );
    }

    private function openConnection(?string $dn): LdapClient
    {
        $client = $this->buildClient('tcp');

        if ($dn !== null) {
            $client->bind(
                $dn,
                '12345',
            );
        }

        return $client;
    }

    /**
     * The result of a search for the seeded entries on a connection of its own, anonymous without a DN.
     */
    private function searchResultOf(?string $dn): int
    {
        $client = $this->openConnection($dn);

        try {
            return self::searchResult($client);
        } finally {
            $client->unbind();
        }
    }

    private static function searchResult(LdapClient $client): int
    {
        return self::resultOf(static fn() => $client->search(
            Operations::search(Filters::equal(
                'sn',
                'Seeded',
            ))->base('dc=foo,dc=bar'),
        ));
    }

    /**
     * @param callable(): mixed $work
     */
    private static function resultOf(callable $work): int
    {
        try {
            $work();

            return ResultCode::SUCCESS;
        } catch (OperationException $e) {
            return $e->getCode();
        }
    }
}
