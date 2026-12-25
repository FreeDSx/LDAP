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
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;

/**
 * Serves the limits from cn=config, where the first start stores them and the manager changes them.
 */
abstract class DirectorySettingsTestCase extends ServerTestCase
{
    private const LIMITS_DN = ConfigDn::Limits->value;

    private const MAX_SEARCH_SIZE = 'freeDSxLimitSize';

    private const MAX_VALUE_BYTES = 'freeDSxLimitValueBytes';

    private const MAX_ATTRIBUTE_VALUES = 'freeDSxLimitAttributeValues';

    private const SEEDED_ENTRIES = 10;

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    public function test_the_first_start_stores_the_configured_limits_in_the_directory(): void
    {
        $this->startServer(
            maxSearchSize: 7,
            keepStorage: false,
        );

        self::assertSame(
            '7',
            $this->storedMaxSearchSize(),
        );
    }

    public function test_a_restart_serves_the_limits_the_directory_holds_over_the_configured_ones(): void
    {
        $this->startServer(
            maxSearchSize: 2,
            keepStorage: false,
        );
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: true,
        );
        $this->authenticateUser();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::SIZE_LIMIT_EXCEEDED);

        $this->searchSeeded($this->ldapClient());
    }

    public function test_a_restart_with_other_configured_limits_logs_that_the_directory_serves_its_own(): void
    {
        $this->startServer(
            maxSearchSize: 2,
            keepStorage: false,
        );

        self::assertStringContainsString(
            ServerEvent::ConfigOverridden->messageTemplate(),
            $this->startServer(
                maxSearchSize: 0,
                keepStorage: true,
            ),
        );
    }

    public function test_a_limit_the_manager_changes_reloads_the_server_for_new_connections(): void
    {
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: false,
        );
        $this->changeMaxSearchSize('2');

        $this->waitForServerOutput('Server configuration reloaded');
        $this->authenticateUser();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::SIZE_LIMIT_EXCEEDED);

        $this->searchSeeded($this->ldapClient());
    }

    public function test_a_connection_open_before_a_reload_keeps_the_limits_it_started_with(): void
    {
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: false,
        );
        $this->authenticateUser();
        $this->changeMaxSearchSize('2');

        $this->waitForServerOutput('Server configuration reloaded');

        self::assertCount(
            self::SEEDED_ENTRIES,
            $this->searchSeeded($this->ldapClient()),
        );
    }

    public function test_a_config_reloader_is_handed_the_configured_limits_and_not_the_stored_ones(): void
    {
        $flagFile = (string) tempnam(
            sys_get_temp_dir(),
            'freedsx_directory_settings_reload_',
        );
        file_put_contents(
            $flagFile,
            'advertise-search-size',
        );

        try {
            $this->startServer(
                maxSearchSize: 7,
                keepStorage: false,
                extraArgs: ['--reload-flag-file=' . $flagFile],
            );
            $this->changeMaxSearchSize('2');
            $this->waitForServerOutput('Server configuration reloaded');
            $this->changeMaxSearchSize('3');
            $this->waitForServerOutput('Server configuration reloaded');

            self::assertSame(
                FileFlagConfigReloader::altServerFor(7),
                $this->advertisedAltServer(),
            );
        } finally {
            @unlink($flagFile);
        }
    }

    public function test_a_value_the_limits_do_not_accept_is_refused_and_changes_nothing(): void
    {
        $this->startServer(
            maxSearchSize: 5,
            keepStorage: false,
        );

        try {
            $this->changeMaxSearchSize('-1');
            self::fail('A negative search size should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }

        self::assertSame(
            '5',
            $this->storedMaxSearchSize(),
        );
    }

    public function test_a_new_connection_is_held_to_the_value_size_the_manager_last_stored(): void
    {
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: false,
        );
        $answers = [];

        foreach ([
            'lowered' => ['1024'],
            'raised' => ['65536'],
            'removed' => [],
        ] as $change => $limit) {
            $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
                self::LIMITS_DN,
                Change::replace(
                    self::MAX_VALUE_BYTES,
                    ...$limit,
                ),
            )));
            $this->waitForServerOutput('Server configuration reloaded');
            $answers[$change] = [
                $this->answerToAValueOf(2_000),
                $this->answerToAValueOf(40_000),
            ];
        }

        self::assertSame(
            [
                'lowered' => [ResultCode::ADMIN_LIMIT_EXCEEDED, ResultCode::ADMIN_LIMIT_EXCEEDED],
                'raised' => [ResultCode::SUCCESS, ResultCode::SUCCESS],
                'removed' => [ResultCode::SUCCESS, ResultCode::ADMIN_LIMIT_EXCEEDED],
            ],
            $answers,
        );
    }

    public function test_a_new_connection_is_held_to_the_value_count_and_entry_size_the_manager_stored(): void
    {
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: false,
        );
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::LIMITS_DN,
            Change::replace(
                self::MAX_ATTRIBUTE_VALUES,
                '16',
            ),
            Change::replace(
                'freeDSxLimitEntryBytes',
                '65536',
            ),
        )));
        $this->waitForServerOutput('Server configuration reloaded');

        self::assertSame(
            [
                'values at the count' => ResultCode::SUCCESS,
                'values past the count' => ResultCode::ADMIN_LIMIT_EXCEEDED,
                'an entry within the size' => ResultCode::SUCCESS,
                'an entry past the size' => ResultCode::ADMIN_LIMIT_EXCEEDED,
            ],
            [
                'values at the count' => $this->answerToValuesOf(
                    bytes: 10,
                    count: 16,
                ),
                'values past the count' => $this->answerToValuesOf(
                    bytes: 10,
                    count: 17,
                ),
                'an entry within the size' => $this->answerToValuesOf(
                    bytes: 30_000,
                    count: 1,
                ),
                'an entry past the size' => $this->answerToValuesOf(
                    bytes: 30_000,
                    count: 3,
                ),
            ],
        );
    }

    public function test_a_restart_holds_values_to_the_size_the_directory_stores_over_the_configured_one(): void
    {
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: false,
            extraArgs: ['--max-value-bytes=1024'],
        );
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: true,
        );

        self::assertSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $this->answerToAValueOf(2_000),
        );
    }

    public function test_an_entry_limit_below_the_lowest_it_may_be_is_refused(): void
    {
        $this->startServer(
            maxSearchSize: 0,
            keepStorage: false,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::LIMITS_DN,
            Change::replace(
                self::MAX_ATTRIBUTE_VALUES,
                '15',
            ),
        )));
    }

    public function test_a_limit_the_manager_removed_stays_removed_across_a_restart(): void
    {
        $this->startServer(
            maxSearchSize: 5,
            keepStorage: false,
        );
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::LIMITS_DN,
            Change::reset(self::MAX_SEARCH_SIZE),
        )));

        $this->startServer(
            maxSearchSize: 5,
            keepStorage: true,
        );

        self::assertNull($this->storedMaxSearchSize());
    }

    public function test_the_manager_cannot_change_which_settings_the_server_has_seeded(): void
    {
        $this->startServer(
            maxSearchSize: 5,
            keepStorage: false,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::LIMITS_DN,
            Change::delete(
                SeededEntryInitializer::SEEDED_SETTING,
                self::MAX_SEARCH_SIZE,
            ),
        )));
    }

    public function test_an_administrator_other_than_the_manager_cannot_change_the_limits(): void
    {
        $this->startServer(
            maxSearchSize: 5,
            keepStorage: false,
        );
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->sendAndReceive(Operations::modify(
            self::LIMITS_DN,
            Change::replace(
                self::MAX_SEARCH_SIZE,
                '2',
            ),
        ));
    }

    /**
     * The runner and the storage the server runs with.
     *
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    /**
     * @param list<string> $extraArgs
     * @return string what the server wrote while starting
     */
    protected function startServer(
        int $maxSearchSize,
        bool $keepStorage,
        array $extraArgs = [],
    ): string {
        return $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--manager',
                '--log',
                '--seed-entries=' . self::SEEDED_ENTRIES,
                '--max-search-size=' . $maxSearchSize,
                ...($keepStorage ? ['--keep-db'] : []),
                ...$extraArgs,
            ],
        );
    }

    protected function changeMaxSearchSize(string $value): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::LIMITS_DN,
            Change::replace(
                self::MAX_SEARCH_SIZE,
                $value,
            ),
        )));
    }

    protected function searchSeeded(LdapClient $client): Entries
    {
        return $client->search(
            Operations::search(Filters::equal(
                'sn',
                'Seeded',
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
    }

    private function answerToAValueOf(int $bytes): int
    {
        return $this->answerToValuesOf(
            bytes: $bytes,
            count: 1,
        );
    }

    /**
     * The result code an administrator on a new connection gets for storing this many descriptions of the given size.
     */
    private function answerToValuesOf(
        int $bytes,
        int $count,
    ): int {
        $values = array_map(
            static fn(int $number): string => str_pad(
                (string) $number,
                $bytes,
                'x',
            ),
            range(
                1,
                $count,
            ),
        );
        $client = $this->buildClient('tcp');
        $client->bind(
            'cn=admin,dc=foo,dc=bar',
            '12345',
        );

        try {
            $client->sendAndReceive(Operations::modify(
                'cn=user,dc=foo,dc=bar',
                Change::replace(
                    'description',
                    ...$values,
                ),
            ));

            return ResultCode::SUCCESS;
        } catch (OperationException $e) {
            return $e->getCode();
        } finally {
            $client->unbind();
        }
    }

    private function storedMaxSearchSize(): ?string
    {
        return $this->asManager(static fn(LdapClient $manager): ?string => $manager->read(
            self::LIMITS_DN,
            [self::MAX_SEARCH_SIZE],
        )?->get(self::MAX_SEARCH_SIZE)?->firstValue());
    }
}
