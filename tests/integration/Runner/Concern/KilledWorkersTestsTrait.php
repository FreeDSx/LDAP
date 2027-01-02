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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

use FreeDSx\Ldap\Server\Logging\ServerEvent;

use function count;

/**
 * What becomes of the connections of workers that are killed.
 */
trait KilledWorkersTestsTrait
{
    public function testTheConnectionsOfKilledWorkersNoLongerCountOnceOthersReplaceThem(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--log', '--monitor', '--max-connections=2'],
        );
        $holders = $this->openRawClients(2);
        $this->waitForServerOutputCount(
            ServerEvent::ClientConnected->messageTemplate(),
            2,
        );
        $isServedWhileFull = $this->bindsUser($this->buildClient('tcp'));

        $this->killEachWorker();
        $isServedAfterwards = $this->bindsUser($this->ldapClient());
        $areReplaced = $this->pollUntil(fn(): bool => count($this->serverChildPids()) >= self::WORKERS);
        $this->closeRawClients($holders);
        $this->authenticateAdmin();
        $onlyThisClient = [
            'serverWorkers' => ['2'],
            'connectionsActive' => ['1'],
        ];
        $monitored = self::pollFor(
            fn(): array => $this->ldapClient()
                ->readOrFail(
                    'cn=monitor',
                    ['serverWorkers', 'connectionsActive'],
                )
                ->toArray(),
            static fn(array $values): bool => $values === $onlyThisClient,
            timeoutSeconds: 5.0,
        );

        self::assertSame(
            [false, true, true, $onlyThisClient],
            [$isServedWhileFull, $isServedAfterwards, $areReplaced, $monitored],
        );
    }

    /**
     * Kills the workers one at a time, each once the server has logged the loss of the one before.
     */
    abstract protected function killEachWorker(): void;
}
