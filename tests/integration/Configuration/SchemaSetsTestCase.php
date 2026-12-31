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
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\ManagedServerTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

use function array_values;

/**
 * Serves schema sets the manager adds while the server runs.
 */
abstract class SchemaSetsTestCase extends ServerTestCase
{
    use ManagedServerTrait;
    use RawClientQueueTrait;

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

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

    public function test_an_added_set_ends_the_open_connections_and_a_changed_description_does_not(): void
    {
        $beforeAdd = $this->boundRawQueue();
        $this->addColors();
        $endedWith = self::endOf($beforeAdd);

        $beforeDescription = $this->openConnection(self::ADMIN_DN);
        $this->changeSetting(
            SchemaSetFixture::dn('acme'),
            'description',
            'Colors',
        );

        self::assertSame(
            [
                ResultCode::UNAVAILABLE,
                'dn:' . self::ADMIN_DN,
            ],
            [
                $endedWith,
                $beforeDescription->whoami(),
            ],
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
            $alreadyOpen = $this->boundRawQueue();
            $this->asManager(static fn(LdapClient $manager) => $manager->create(SchemaSetFixture::entry('acme')));
            $endedWith = self::endOf($alreadyOpen);
            $addResult = $this->addResultOf(self::widget());
        } finally {
            $flagFile->remove();
        }

        self::assertSame(
            [
                ResultCode::UNAVAILABLE,
                ResultCode::SUCCESS,
            ],
            [
                $endedWith,
                $addResult,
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

    private function addColors(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(SchemaSetFixture::entry('acme')));
        $this->waitForReload();
    }

    /**
     * Waits for the server to end the session and returns the result code it gives.
     */
    private static function endOf(ClientQueue $session): int
    {
        try {
            $session->getMessage();
            self::fail('The server answered a request it was not sent.');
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

    private static function widget(): Entry
    {
        return Entry::fromArray(
            self::WIDGET_DN,
            [
                'objectClass' => [
                    'device',
                    'extensibleObject',
                ],
                'acmeColor' => 'Blue',
            ],
        );
    }
}
