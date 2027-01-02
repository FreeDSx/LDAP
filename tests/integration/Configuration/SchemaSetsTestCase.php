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

use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncNewCookie;
use FreeDSx\Ldap\Operation\Response\SyncInfo\SyncRefreshPresent;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\ManagedServerTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\AuditLogFile;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

use function array_fill;
use function array_map;
use function array_push;
use function array_values;
use function str_contains;

/**
 * Serves schema sets the manager adds while the server runs.
 */
abstract class SchemaSetsTestCase extends ServerTestCase
{
    use ManagedServerTrait;
    use RawClientQueueTrait;

    protected const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const WIDGET_DN = 'cn=widget,dc=foo,dc=bar';

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
        $this->startServer('--log');
    }

    public function test_an_added_set_is_used_by_new_connections_and_read_back_by_name(): void
    {
        $this->addColors();

        self::assertSame(
            [
                'new' => ResultCode::SUCCESS,
                'found' => [self::WIDGET_DN],
                'definitions' => [SchemaSetFixture::COLOR],
            ],
            [
                'new' => $this->addResultOf(self::widget()),
                'found' => $this->namesWithColor('BLUE'),
                'definitions' => $this->storedDefinitions(),
            ],
        );
    }

    public function test_an_added_set_is_used_by_a_connection_already_open_that_stays_logged_in(): void
    {
        $alreadyOpen = $this->openConnection(self::ADMIN_DN);
        $this->addColors();

        self::assertSame(
            [
                'add' => ResultCode::SUCCESS,
                'identity' => 'dn:' . self::ADMIN_DN,
                'found' => [self::WIDGET_DN],
            ],
            [
                'add' => self::addResultOnceSwitched(
                    $alreadyOpen,
                    self::widget(),
                ),
                'identity' => $alreadyOpen->whoami(),
                'found' => $this->namesWithColor('BLUE'),
            ],
        );
    }

    public function test_a_connection_already_open_is_not_sent_a_value_of_an_added_confidential_attribute(): void
    {
        $alreadyOpen = $this->openConnection('cn=user,dc=foo,dc=bar');
        $this->addSet(SchemaSetFixture::entry(
            'secrets',
            [SchemaSetFixture::SECRET],
        ));
        $addResult = $this->addResultOf(self::widget(
            'acmeSecret',
            'hidden',
        ));

        self::assertSame(
            [
                ResultCode::SUCCESS,
                ['cn' => ['widget']],
            ],
            [
                $addResult,
                $alreadyOpen->readOrFail(
                    self::WIDGET_DN,
                    [
                        'cn',
                        'acmeSecret',
                    ],
                )->toArray(),
            ],
        );
    }

    public function test_a_value_of_an_added_secret_attribute_is_left_out_of_the_audit_log(): void
    {
        $auditLog = new AuditLogFile();
        $auditLog->remove();

        try {
            $this->startServer(
                '--log',
                '--journal=audit',
            );
            $this->addSet(SchemaSetFixture::entry(
                'pins',
                [SchemaSetFixture::PIN],
            ));
            $addResult = $this->addResultOf(self::widget(
                'acmePin',
                '1234',
            ));
            $this->openConnection(self::ADMIN_DN)->delete(self::WIDGET_DN);
            $written = self::pollFor(
                $auditLog->contents(...),
                static fn(string $contents): bool => str_contains(
                    $contents,
                    '"pre_image":{"objectClass"',
                ),
            );
        } finally {
            $auditLog->remove();
        }

        self::assertSame(
            ResultCode::SUCCESS,
            $addResult,
        );
        self::assertStringContainsString(
            '"pre_image":{"objectClass"',
            $written,
        );
        self::assertStringNotContainsString(
            'acmePin',
            $written,
        );
    }

    public function test_several_sets_and_an_entry_that_uses_them_are_added_over_one_connection(): void
    {
        $results = $this->asManager(static function (LdapClient $manager): array {
            $sets = [
                SchemaSetFixture::entry('acme'),
                SchemaSetFixture::entry(
                    'badges',
                    [SchemaSetFixture::BADGE],
                ),
                SchemaSetFixture::entry(
                    'phones',
                    [SchemaSetFixture::PHONE],
                ),
            ];
            $results = array_map(
                static fn(Entry $set): int => self::resultOf(static fn() => $manager->create($set)),
                $sets,
            );
            $results[] = self::addResultOnceSwitched(
                $manager,
                self::widget(
                    'acmePhone',
                    '+1 555 0100',
                ),
            );

            return $results;
        });

        self::assertSame(
            array_fill(
                start_index: 0,
                count: 4,
                value: ResultCode::SUCCESS,
            ),
            $results,
        );
    }

    public function test_a_paged_search_continues_after_a_set_is_added(): void
    {
        $search = Operations::search(Filters::not(Filters::equal(
            'objectClass',
            'device',
        )))->base('dc=foo,dc=bar');
        $alreadyOpen = $this->openConnection(self::ADMIN_DN);
        $all = $alreadyOpen->search($search)->toArray();
        $paging = $alreadyOpen->paging(
            $search,
            2,
        );
        $paged = $paging->getEntries()->toArray();

        $this->addColors();
        $addResult = self::addResultOnceSwitched(
            $alreadyOpen,
            self::widget(),
        );
        while ($paging->hasEntries()) {
            array_push(
                $paged,
                ...$paging->getEntries()->toArray(),
            );
        }

        self::assertEquals(
            [
                ResultCode::SUCCESS,
                $all,
            ],
            [
                $addResult,
                $paged,
            ],
        );
    }

    public function test_an_added_set_ends_a_search_in_progress(): void
    {
        $this->setServerMode('ldap-server');
        $this->startServer(
            '--log',
            '--allow-sync',
        );
        $listening = $this->boundRawQueue();
        $listening->sendMessage(new LdapMessageRequest(
            2,
            Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar'),
            new SyncRequestControl(SyncRequestControl::MODE_REFRESH_AND_PERSIST),
        ));
        do {
            $response = $listening->getMessage(2)->getResponse();
        } while (!$response instanceof SyncRefreshPresent);

        $this->addColors();

        self::assertSame(
            ResultCode::UNAVAILABLE,
            self::endOf($listening),
        );
    }

    public function test_an_added_set_is_used_even_while_the_config_reloader_fails(): void
    {
        $flagFile = FlagFile::create('invalid');

        try {
            $this->startServer(
                '--log',
                '--reload-flag-file=' . $flagFile->path,
            );
            $alreadyOpen = $this->openConnection(self::ADMIN_DN);
            $this->asManager(static fn(LdapClient $manager) => $manager->create(SchemaSetFixture::entry('acme')));
            $addResult = self::addResultOnceSwitched(
                $alreadyOpen,
                self::widget(),
            );
            $found = $this->namesWithColor('BLUE');
        } finally {
            $flagFile->remove();
        }

        self::assertSame(
            [
                ResultCode::SUCCESS,
                [self::WIDGET_DN],
            ],
            [
                $addResult,
                $found,
            ],
        );
    }

    public function test_an_added_set_is_served_after_a_restart(): void
    {
        $this->addColors();
        $this->addResultOf(self::widget());

        $this->startServer('--keep-db');

        self::assertSame(
            [self::WIDGET_DN],
            $this->namesWithColor('BLUE'),
        );
    }

    #[DataProvider('unusableSetProvider')]
    public function test_a_set_the_server_could_not_use_is_refused_and_not_stored(Entry $set): void
    {
        $refusedCode = $this->managerResult(Operations::add($set));

        self::assertSame(
            [ResultCode::CONSTRAINT_VIOLATION, false],
            [
                $refusedCode,
                $this->isStored($set),
            ],
        );
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function unusableSetProvider(): iterable
    {
        yield 'a name the server already defines' => [
            SchemaSetFixture::entry(
                'acme',
                ["( 1.3.6.1.4.1.99999.20.1 NAME 'mail' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"],
            ),
        ];
        yield 'a syntax that does not exist' => [
            SchemaSetFixture::entry(
                'acme',
                ["( 1.3.6.1.4.1.99999.20.1 NAME 'acmeColor' SYNTAX 1.3.6.1.4.1.99999.30.1 )"],
            ),
        ];
        yield 'a definition that does not parse' => [
            SchemaSetFixture::entry(
                'acme',
                ['( broken'],
            ),
        ];
    }

    #[DataProvider('storedSetRequestProvider')]
    public function test_only_the_description_of_a_stored_set_can_be_changed(
        RequestInterface $request,
        int $resultCode,
    ): void {
        $this->addColors();

        self::assertSame(
            [$resultCode, [SchemaSetFixture::COLOR]],
            [
                $this->managerResult($request),
                $this->storedDefinitions(),
            ],
        );
    }

    /**
     * @return iterable<string, array{RequestInterface, int}>
     */
    public static function storedSetRequestProvider(): iterable
    {
        $dn = SchemaSetFixture::dn('acme');

        yield 'its description' => [
            Operations::modify(
                $dn,
                Change::replace(
                    'description',
                    'Colors',
                ),
            ),
            ResultCode::SUCCESS,
        ];
        yield 'a definition' => [
            Operations::modify(
                $dn,
                Change::add(
                    'attributeTypes',
                    SchemaSetFixture::BADGE,
                ),
            ),
            ResultCode::UNWILLING_TO_PERFORM,
        ];
        yield 'a delete' => [
            Operations::delete($dn),
            ResultCode::UNWILLING_TO_PERFORM,
        ];
    }

    public function test_an_administrator_can_neither_read_nor_add_a_set(): void
    {
        $this->addColors();
        $admin = $this->openConnection(self::ADMIN_DN);

        self::assertSame(
            [
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ],
            [
                self::resultOf(static fn() => $admin->readOrFail(SchemaSetFixture::dn('acme'))),
                self::resultOf(static fn() => $admin->create(SchemaSetFixture::entry(
                    'badges',
                    [SchemaSetFixture::BADGE],
                ))),
            ],
        );
    }

    public function test_an_entry_that_is_not_a_set_cannot_hold_definitions(): void
    {
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $this->addResultOf(Entry::fromArray(
                self::WIDGET_DN,
                [
                    'objectClass' => [
                        'device',
                        'extensibleObject',
                    ],
                    'attributeTypes' => SchemaSetFixture::COLOR,
                ],
            )),
        );
    }

    protected function addResultOf(Entry $entry): int
    {
        $admin = $this->openConnection(self::ADMIN_DN);

        try {
            return self::resultOf(static fn() => $admin->create($entry));
        } finally {
            $admin->unbind();
        }
    }

    /**
     * Adds an entry over an open connection that may only be told of the schema the entry needs a moment later.
     */
    protected static function addResultOnceSwitched(
        LdapClient $alreadyOpen,
        Entry $entry,
    ): int {
        return self::pollFor(
            static fn(): int => self::resultOf(static fn() => $alreadyOpen->create($entry)),
            static fn(int $result): bool => $result === ResultCode::SUCCESS,
        );
    }

    protected function addSet(Entry $set): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create($set));
        $this->waitForReload();
    }

    protected static function widget(
        string $attribute = 'acmeColor',
        string $value = 'Blue',
    ): Entry {
        return Entry::fromArray(
            self::WIDGET_DN,
            [
                'objectClass' => [
                    'device',
                    'extensibleObject',
                ],
                $attribute => $value,
            ],
        );
    }

    private function addColors(): void
    {
        $this->addSet(SchemaSetFixture::entry('acme'));
    }

    /**
     * Waits for the server to end the session and returns the result code it gives.
     */
    private static function endOf(ClientQueue $session): int
    {
        try {
            self::pollFor(
                static fn(): mixed => $session->getMessage()->getResponse(),
                static fn(mixed $response): bool => !$response instanceof SyncNewCookie,
            );
            self::fail('The server did not end the session.');
        } catch (UnsolicitedNotificationException $e) {
            self::assertTrue($e->isNoticeOfDisconnection());

            return $e->getCode();
        } finally {
            $session->close();
        }
    }

    /**
     * @return list<string>
     */
    private function namesWithColor(string $color): array
    {
        $admin = $this->openConnection(self::ADMIN_DN);
        $names = [];

        try {
            $found = $admin->search(Operations::search(Filters::equal(
                'acmeColor',
                $color,
            ))->base('dc=foo,dc=bar'));

            foreach ($found as $entry) {
                $names[] = $entry->getDn()->toString();
            }
        } finally {
            $admin->unbind();
        }

        return $names;
    }

    /**
     * @return list<string>
     */
    private function storedDefinitions(): array
    {
        $set = $this->asManager(static fn(LdapClient $manager): Entry => $manager->readOrFail(
            SchemaSetFixture::dn('acme'),
            ['attributeTypes'],
        ));

        return array_values($set->get('attributeTypes')?->getValues() ?? []);
    }

    private function isStored(Entry $set): bool
    {
        return $this->asManager(
            static fn(LdapClient $manager): bool => $manager->read($set->getDn()->toString()) !== null,
        );
    }
}
