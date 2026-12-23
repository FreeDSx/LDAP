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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\DerivedNodeSecret;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonceStore;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;

/**
 * A replica changing its own password on its provider, and reaching the provider with it afterwards.
 */
trait ReplicaPasswordRotationTestsTrait
{
    /**
     * @param list<string> $bindArgs
     */
    #[DataProvider('replicaBindProvider')]
    public function test_a_replica_asked_to_rotate_syncs_by_its_new_password_until_it_is_reset(array $bindArgs): void
    {
        $this->startReplica([
            '--secure-upstream',
            ...$bindArgs,
        ]);
        $this->requestRotation();

        $isReplaced = $this->pollUntil(fn(): bool => !$this->providerAccepts(SyncOptionGroup::REPLICA_PASSWORD));
        $syncsAfterRotation = $this->reachesReplica('rotated');

        $this->startReplica([
            '--secure-upstream',
            '--keep-db',
            '--keep-provider-db',
            ...$bindArgs,
        ]);
        $syncsAfterRestart = $this->reachesReplica('restarted');

        $this->resetPassword(SyncOptionGroup::REPLICA_PASSWORD);

        self::assertSame(
            [
                'replaced' => true,
                'syncs after the rotation' => true,
                'syncs after a restart' => true,
                'syncs after a reset' => true,
            ],
            [
                'replaced' => $isReplaced,
                'syncs after the rotation' => $syncsAfterRotation,
                'syncs after a restart' => $syncsAfterRestart,
                'syncs after a reset' => $this->reachesReplica('reset'),
            ],
        );
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function replicaBindProvider(): iterable
    {
        yield 'simple' => [[]];
        yield 'SCRAM-SHA-256' => [['--scram-bind']];
    }

    public function test_a_replica_recovers_when_the_provider_took_its_new_password_but_the_answer_was_lost(): void
    {
        // Over plaintext the replica learns of the request without acting on it.
        $this->startReplica();
        $this->requestRotation();
        $isAsked = $this->pollUntil(fn(): bool => $this->waitForReplicaConfig(
            SyncOptionGroup::REPLICA_DN,
            attributes: [NodeEntry::ATTRIBUTE_ROTATION_REQUESTED],
        )?->has(NodeEntry::ATTRIBUTE_ROTATION_REQUESTED) === true);

        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--keep-db',
                '--provider-down',
                '--secure-upstream',
            ],
        );
        $pending = (string) $this->heldNonce(NodeNonceStore::PENDING);

        $this->startReplica([
            '--keep-db',
            '--keep-provider-db',
        ]);
        $this->resetPassword(DerivedNodeSecret::from(
            SyncOptionGroup::REPLICA_PASSWORD,
            $pending,
        ));
        $syncs = $this->reachesReplica('recovered');

        self::assertTrue($isAsked);
        self::assertNotSame(
            '',
            $pending,
        );
        self::assertTrue($syncs);
        self::assertSame(
            $pending,
            $this->heldNonce(NodeNonceStore::CURRENT),
        );
    }

    /**
     * @param list<string> $args
     */
    private function startReplica(array $args = []): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                ...$args,
            ],
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
    }

    private function requestRotation(): void
    {
        $this->changeRegistration(Change::replace(
            NodeEntry::ATTRIBUTE_ROTATION_REQUESTED,
            '20261222120000Z',
        ));
    }

    private function resetPassword(string $password): void
    {
        $this->changeRegistration(Change::replace(
            'userPassword',
            $password,
        ));
    }

    private function changeRegistration(Change $change): void
    {
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            SyncOptionGroup::REPLICA_DN,
            $change,
        )));
    }

    private function providerAccepts(string $password): bool
    {
        return $this->binds(
            $this->providerClient(),
            SyncOptionGroup::REPLICA_DN,
            $password,
        );
    }

    private function reachesReplica(string $name): bool
    {
        $dn = "cn={$name},ou=people,dc=foo,dc=bar";
        $this->writeToProvider(static function (LdapClient $provider) use ($dn, $name): void {
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => $name,
                    'sn' => $name,
                ],
            ));
        });

        return $this->waitForReplica($dn) !== null;
    }

    private function heldNonce(string $attribute): ?string
    {
        return $this->waitForReplicaConfig(
            ConfigDn::NodeCredential->value,
            attributes: [$attribute],
        )?->get($attribute)?->firstValue();
    }
}
