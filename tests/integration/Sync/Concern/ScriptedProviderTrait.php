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

namespace Tests\Integration\FreeDSx\Ldap\Sync\Concern;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Sync\SyncRepl;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * Syncs from a provider that follows a script.
 */
trait ScriptedProviderTrait
{
    /**
     * @param class-string $scenario
     */
    protected function startProvider(string $scenario): void
    {
        $this->createServerProcess(
            'tcp',
            ['--scenario=' . $scenario],
        );
    }

    protected function syncRepl(): SyncRepl
    {
        return $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port())
                ->setServers(['127.0.0.1'])
                ->setBaseDn('dc=foo,dc=bar'),
        )->syncRepl();
    }
}
