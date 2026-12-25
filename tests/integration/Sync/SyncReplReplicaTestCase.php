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

namespace Tests\Integration\FreeDSx\Ldap\Sync;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ProviderPasswordPolicyTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaAccessTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaCredentialGroupTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaLinkedValueTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaMonitorTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaPasswordPolicyTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaPasswordRotationTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaPropagationTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaRefreshTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaServingTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaSharedConfigurationTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaWriteReferralTestsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\TestWorker;
use Throwable;

/**
 * A read-only replica mirroring a locally spawned provider over RFC 4533.
 */
abstract class SyncReplReplicaTestCase extends ServerTestCase
{
    use ProviderPasswordPolicyTrait;
    use ReplicaMonitorTrait;
    use ReplicaServingTrait;
    use ReplicaAccessTestsTrait;
    use ReplicaCredentialGroupTestsTrait;
    use ReplicaLinkedValueTestsTrait;
    use ReplicaPasswordPolicyTestsTrait;
    use ReplicaPasswordRotationTestsTrait;
    use ReplicaPropagationTestsTrait;
    use ReplicaRefreshTestsTrait;
    use ReplicaSharedConfigurationTestsTrait;
    use ReplicaWriteReferralTestsTrait;

    public function setUp(): void
    {
        $this->setServerMode('ldap-replica');

        parent::setUp();
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
    }

    /**
     * Hook for subclasses to name the runner the replica and its provider run under.
     *
     * @return list<string>
     */
    protected static function runnerArgs(): array
    {
        return [];
    }

    /**
     * Restarts both servers on the databases they hold, with the provider replaying changes the replica missed.
     */
    private function restartAfterProviderChanges(string $changes): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--keep-db',
                '--keep-provider-db',
                '--provider-changes=' . $changes,
            ],
        );
    }

    /**
     * The result code the replica answers the work with on a connection of its own, success when it throws nothing.
     *
     * @param callable(LdapClient): mixed $work
     */
    private function resultCodeOf(callable $work): int
    {
        $client = $this->buildClient('tcp');

        try {
            $work($client);

            return ResultCode::SUCCESS;
        } catch (BindException|OperationException $e) {
            return $e->getCode();
        } finally {
            try {
                $client->unbind();
            } catch (Throwable) {
                // The connection may already be gone after a refused request.
            }
        }
    }

    private function replicaBinds(
        string $dn,
        string $password,
    ): bool {
        return $this->binds(
            $this->buildClient('tcp'),
            $dn,
            $password,
        );
    }

    private function binds(
        LdapClient $client,
        string $dn,
        string $password,
    ): bool {
        try {
            $client->bind(
                $dn,
                $password,
            );

            return true;
        } catch (BindException) {
            return false;
        } finally {
            try {
                $client->unbind();
            } catch (Throwable) {
                // The connection may already be gone after a failed bind.
            }
        }
    }

    private function assertBind(
        string $dn,
        string $password,
        bool $shouldSucceed,
    ): void {
        self::assertSame(
            $shouldSucceed,
            $this->replicaBinds(
                $dn,
                $password,
            ),
            sprintf(
                'Expected the bind for %s to %s.',
                $dn,
                $shouldSucceed ? 'succeed' : 'fail',
            ),
        );
    }

    /**
     * Reads as the replica's manager, the one identity there that may read configuration.
     *
     * @param list<string> $attributes
     */
    private function waitForReplicaConfig(
        string $dn,
        bool $gone = false,
        array $attributes = ['*', '+'],
        float $timeoutSeconds = 15.0,
    ): ?Entry {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $entry = $this->asManager(static fn(LdapClient $manager): ?Entry => $manager->read(
                $dn,
                $attributes,
            ));

            if (($entry === null) === $gone) {
                return $entry;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $entry;
    }

    private function providerClient(): LdapClient
    {
        return $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port(TestWorker::OFFSET_PROVIDER))
                ->setServers(['127.0.0.1']),
        );
    }

    /**
     * @template T
     *
     * @param callable(LdapClient): T $work
     *
     * @return T
     */
    private function asProviderManager(callable $work): mixed
    {
        $manager = $this->providerClient();
        $manager->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );

        try {
            return $work($manager);
        } finally {
            $manager->unbind();
        }
    }

    private function waitForReplica(
        string $dn,
        float $timeoutSeconds = 15.0,
    ): ?Entry {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $entry = $this->tryReadFromReplica($dn);

            if ($entry !== null) {
                return $entry;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return null;
    }

    private function waitForReplicaGone(
        string $dn,
        float $timeoutSeconds = 15.0,
    ): ?Entry {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $entry = $this->tryReadFromReplica($dn);

            if ($entry === null) {
                return null;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $entry;
    }

    private function waitForReplicaUuid(
        string $dn,
        string $uuid,
        float $timeoutSeconds = 15.0,
    ): ?string {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $held = $this->tryReadFromReplica(
                $dn,
                ['entryUUID'],
            )?->get('entryUUID')?->firstValue();

            if ($held === $uuid) {
                return $held;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $held;
    }

    /**
     * @param list<string> $attributes
     */
    private function tryReadFromReplica(
        string $dn,
        array $attributes = [],
    ): ?Entry {
        try {
            $client = $this->buildClient('tcp');
            $client->bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            );
            $entry = $client->read(
                $dn,
                $attributes,
            );
            $client->unbind();

            return $entry;
        } catch (Throwable) {
            return null;
        }
    }

    private function providerUuidOf(string $dn): string
    {
        $uuid = null;

        $this->writeToProvider(static function (LdapClient $provider) use ($dn, &$uuid): void {
            $uuid = $provider->read(
                $dn,
                ['entryUUID'],
            )?->get('entryUUID')?->firstValue();
        });

        self::assertIsString($uuid);

        return $uuid;
    }

    /**
     * @param callable(LdapClient): void $write
     */
    private function writeToProvider(callable $write): void
    {
        $provider = $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port(TestWorker::OFFSET_PROVIDER))
                ->setServers(['127.0.0.1'])
                ->setSslValidateCert(false),
        );

        try {
            $provider->bind(
                'cn=admin,dc=foo,dc=bar',
                '12345',
            );
            $write($provider);
        } finally {
            $provider->unbind();
        }
    }
}
