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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use Tests\Support\FreeDSx\Ldap\TestWorker;

use function file_exists;
use function unlink;

/**
 * A read-only replica losing or regaining an account's hash as the account moves through the policy's groups.
 */
trait ReplicaCredentialGroupTestsTrait
{
    private const GROUP_ACCOUNT = 'cn=user,dc=foo,dc=bar';

    private const NESTED_DELETE_CHANGES = __DIR__ . '/../../../resources/changes/replica-nested-group-delete.ldif';

    public function test_a_replica_drops_and_regains_a_hash_as_its_account_joins_and_leaves_a_deny_group(): void
    {
        $group = 'cn=join-deny,dc=foo,dc=bar';
        $this->createGroupOnProvider(
            $group,
            [$this->createFillerOnProvider('join-filler')],
        );
        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_GROUP,
            $group,
        );

        try {
            $this->waitForReplicaToSettle('join');
            $this->changeOnProvider(
                $group,
                Change::add(
                    'member',
                    self::GROUP_ACCOUNT,
                ),
            );
            $joined = $this->pollUntil(fn(): bool => !$this->replicaHoldsPasswordOf(self::GROUP_ACCOUNT));
            $this->changeOnProvider(
                $group,
                Change::delete(
                    'member',
                    self::GROUP_ACCOUNT,
                ),
            );
            $left = $this->pollUntil(fn(): bool => $this->replicaHoldsPasswordOf(self::GROUP_ACCOUNT));
        } finally {
            $this->liftReplicaCredentialPolicy(NodeEntry::ATTRIBUTE_DENY_GROUP);
        }

        self::assertSame(
            [true, true],
            [
                $joined,
                $left,
            ],
        );
    }

    public function test_a_replica_drops_a_hash_as_its_account_joins_a_group_nested_empty_in_a_deny_group(): void
    {
        $outer = 'cn=nest-deny,dc=foo,dc=bar';
        $inner = 'cn=nest-inner,dc=foo,dc=bar';
        $this->createGroupOnProvider(
            $inner,
            [],
        );
        $this->createGroupOnProvider(
            $outer,
            [
                $this->createFillerOnProvider('nest-filler'),
                $inner,
            ],
        );
        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_GROUP,
            $outer,
        );

        try {
            $this->waitForReplicaToSettle('nest');
            $this->changeOnProvider(
                $inner,
                Change::add(
                    'member',
                    self::GROUP_ACCOUNT,
                ),
            );
            $joined = $this->pollUntil(fn(): bool => !$this->replicaHoldsPasswordOf(self::GROUP_ACCOUNT));
            $this->changeOnProvider(
                $outer,
                Change::delete(
                    'member',
                    $inner,
                ),
            );
            $unnested = $this->pollUntil(fn(): bool => $this->replicaHoldsPasswordOf(self::GROUP_ACCOUNT));
        } finally {
            $this->liftReplicaCredentialPolicy(NodeEntry::ATTRIBUTE_DENY_GROUP);
        }

        self::assertSame(
            [true, true],
            [
                $joined,
                $unnested,
            ],
        );
    }

    public function test_a_replica_resuming_past_a_nested_group_delete_regains_the_hash(): void
    {
        $this->runWithCheckpointThenResume(
            'cn=away-outer,dc=foo,dc=bar',
            'cn=away-inner,dc=foo,dc=bar',
            self::NESTED_DELETE_CHANGES,
        );

        self::assertTrue($this->pollUntil(fn(): bool => $this->replicaHoldsPasswordOf(self::GROUP_ACCOUNT)));
    }

    /**
     * Runs a replica keeping its cookie in a file, denies the account through a nested group, then resumes it.
     */
    private function runWithCheckpointThenResume(
        string $denyGroup,
        string $nested,
        string $changes,
    ): void {
        $checkpoint = TestWorker::path('replica-groups.cookie');

        if (file_exists($checkpoint)) {
            unlink($checkpoint);
        }
        $this->runReplicaWithCheckpoint($checkpoint);
        $this->waitForReplicaMonitor(self::replicaStateIs('persisting'));
        $this->createGroupOnProvider(
            $nested,
            [self::GROUP_ACCOUNT],
        );
        $this->createGroupOnProvider(
            $denyGroup,
            [
                $this->createFillerOnProvider('away-filler'),
                $nested,
            ],
        );
        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_GROUP,
            $denyGroup,
        );
        $this->waitForReplicaToSettle('away');
        self::assertFalse($this->replicaHoldsPasswordOf(self::GROUP_ACCOUNT));

        $this->stopServer();
        $this->runReplicaWithCheckpoint(
            $checkpoint,
            [
                '--keep-db',
                '--keep-provider-db',
                '--provider-changes=' . $changes,
            ],
        );
        $this->waitForReplicaServing();
    }

    /**
     * Waits for a marker written after the policy, read as the manager the policy never refuses.
     */
    private function waitForReplicaToSettle(string $name): void
    {
        $marker = 'cn=' . $name . '-settled,dc=foo,dc=bar';
        $this->createFillerOnProvider($name . '-settled');

        self::assertTrue($this->pollUntil(fn(): bool => $this->asManager(
            static function (LdapClient $manager) use ($marker): bool {
                try {
                    return $manager->read($marker) !== null;
                } catch (OperationException) {
                    return false;
                }
            },
        )));
    }

    /**
     * Lifts the policy and waits for the account's hash to return.
     */
    private function liftReplicaCredentialPolicy(string $attribute): void
    {
        $this->setReplicaCredentialPolicy(
            $attribute,
            null,
        );

        self::assertTrue($this->pollUntil(fn(): bool => $this->replicaHoldsPasswordOf(self::GROUP_ACCOUNT)));
    }

    /**
     * Creates a passwordless account that keeps a group non-empty.
     */
    private function createFillerOnProvider(string $name): string
    {
        $dn = 'cn=' . $name . ',dc=foo,dc=bar';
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

        return $dn;
    }

    /**
     * @param list<string> $members The DNs the group names, or none for an empty group.
     */
    private function createGroupOnProvider(
        string $dn,
        array $members,
    ): void {
        $attributes = [
            'objectClass' => 'groupOfNames',
            'cn' => (new Dn($dn))->getRdn()->getValue(),
        ];

        if ($members !== []) {
            $attributes['member'] = $members;
        }

        $this->writeToProvider(static function (LdapClient $provider) use ($dn, $attributes): void {
            $provider->create(Entry::fromArray(
                $dn,
                $attributes,
            ));
        });
    }

    private function changeOnProvider(
        string $dn,
        Change $change,
    ): void {
        $this->writeToProvider(static function (LdapClient $provider) use ($dn, $change): void {
            $provider->sendAndReceive(Operations::modify(
                $dn,
                $change,
            ));
        });
    }
}
