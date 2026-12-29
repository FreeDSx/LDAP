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

namespace Tests\Integration\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\Group;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\BrokenDatabaseTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\LinkedReferenceTestsTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\QueryWorkerProcesses;

use function array_map;
use function array_values;

/**
 * Runs the storage suite against SQLite on the fiber runner, in a directory large enough for its query workers.
 */
#[Group('runner-twin-fiber')]
final class LdapBackendSqliteFiberStorageTest extends LdapBackendStorageTestCase
{
    use BrokenDatabaseTestsTrait;
    use LinkedReferenceTestsTrait;

    private const OPEN_FILE_LIMIT = 64;

    private const MORE_CLIENTS_THAN_FIT = 100;

    public function testARequestFailedByABrokenDatabaseIsLoggedWhileNoFileCanBeOpened(): void
    {
        $this->requireLinux('Other systems may turn a client away unreported once no file can be opened.');
        $this->createServerProcess(
            'tcp',
            [...static::storageExtraArgs(), '--allow-anonymous-writes', '--log'],
            self::OPEN_FILE_LIMIT,
        );
        $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar');
        $this->dropTheEntries();

        $clients = $this->openRawClients(self::MORE_CLIENTS_THAN_FIT);
        $this->waitForServerOutput('Failed to accept incoming connection.');
        $resultCode = $this->resultCodeOf(fn() => $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar'));
        $output = $this->waitForServerOutput("event='ldap.operation.failed'");
        $this->closeRawClients($clients);

        self::assertSame(
            ResultCode::OTHER,
            $resultCode,
        );
        self::assertStringContainsString(
            'no such table: entries',
            $output,
        );
    }

    public function testOnlyALongSearchIsReadInAQueryWorker(): void
    {
        $this->startServerWithoutQueryWorkers();

        $this->ldapClient()->readOrFail('cn=user,dc=foo,dc=bar');
        $forARead = $this->queryWorkers();
        $this->peopleInOrder();
        $forASortedSearch = $this->queryWorkers();

        self::assertCount(
            0,
            $forARead,
        );
        self::assertCount(
            1,
            $forASortedSearch,
        );
    }

    public function testRequestsAreServedAfterTheQueryWorkersWereKilled(): void
    {
        $this->startServerWithoutQueryWorkers();
        $this->createPerson('first');
        $this->peopleInOrder();

        self::assertCount(
            2,
            $this->queryWorkers(),
        );

        $this->killQueryWorkers();
        $this->createPerson('second');

        self::assertSame(
            ['cn=first,dc=foo,dc=bar', 'cn=second,dc=foo,dc=bar'],
            $this->peopleInOrder(),
        );
    }

    protected static function storageExtraArgs(): array
    {
        return [...parent::storageExtraArgs(), '--storage=sqlite', '--large-directory', '--runner=fiber'];
    }

    protected static function sortsPastTheSigned64BitLimits(): bool
    {
        return false;
    }

    private function startServerWithoutQueryWorkers(): void
    {
        $this->requireUnix('Windows starts the server below a shell, not as a child of the test.');
        $this->createServerProcess(
            'tcp',
            [...static::storageExtraArgs(), '--allow-anonymous-writes'],
        );
    }

    /**
     * @return list<int>
     */
    private function queryWorkers(): array
    {
        return QueryWorkerProcesses::ids($this->serverPid());
    }

    private function killQueryWorkers(): void
    {
        QueryWorkerProcesses::kill($this->serverPid());

        self::assertTrue($this->pollUntil(fn(): bool => $this->queryWorkers() === []));
    }

    private function createPerson(string $name): void
    {
        $this->ldapClient()->create(Entry::fromArray(
            "cn=$name,dc=foo,dc=bar",
            [
                'objectClass' => 'person',
                'cn' => $name,
                'sn' => 'Created',
            ],
        ));
    }

    /**
     * @return list<string>
     */
    private function peopleInOrder(): array
    {
        $people = $this->ldapClient()->search(
            Operations::search(Filters::equal(
                'sn',
                'Created',
            ))->base('dc=foo,dc=bar'),
            new SortingControl(SortKey::ascending('cn')),
        );

        return array_values(array_map(
            static fn(Entry $person): string => $person->getDn()->toString(),
            $people->toArray(),
        ));
    }
}
