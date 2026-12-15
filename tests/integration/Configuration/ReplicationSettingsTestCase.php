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

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Response\PasswordModifyResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Utility\Uuid;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

/**
 * Serves the replication settings from cn=config, where the manager changes them for new connections.
 */
abstract class ReplicationSettingsTestCase extends ServerTestCase
{
    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const NODE_PASSWORD = 'a-node-secret-long-enough-for-a-node';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--manager',
                '--require-sync-confidentiality',
                '--log',
            ],
        );
        $this->asManager(
            static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
                self::NODE_DN,
                self::NODE_PASSWORD,
            )),
            startTls: true,
        );
    }

    public function test_the_provider_seeds_its_replication_settings(): void
    {
        $entry = $this->asManager(static fn(LdapClient $manager) => $manager->read(ConfigDn::Replication->value));

        self::assertSame(
            [
                ['TRUE'],
                ['50'],
            ],
            [
                $entry?->get('freeDSxReplicationConfidentiality')?->getValues(),
                $entry?->get('freeDSxReplicationPollInterval')?->getValues(),
            ],
        );
    }

    public function test_a_sync_over_a_plain_connection_is_refused(): void
    {
        self::assertSame(
            ResultCode::CONFIDENTIALITY_REQUIRED,
            $this->syncFailure($this->buildClient('tcp')),
        );
    }

    public function test_a_sync_after_starttls_is_served(): void
    {
        self::assertNull($this->syncFailure($this->nodeClient(startTls: true)));
    }

    public function test_a_password_policy_forward_over_a_plain_connection_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONFIDENTIALITY_REQUIRED);

        $this->buildClient('tcp')->sendAndReceive(new ForwardPasswordPolicyStateRequest(
            Uuid::v4(),
            [new DateTimeImmutable('-1 second')],
        ));
    }

    public function test_a_node_bind_over_a_plain_connection_is_refused(): void
    {
        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::CONFIDENTIALITY_REQUIRED);

        $this->nodeClient(startTls: false);
    }

    public function test_a_node_registered_with_a_password_over_a_plain_connection_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONFIDENTIALITY_REQUIRED);

        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            'cn=edge2,' . ConfigDn::Nodes->value,
            self::NODE_PASSWORD,
        )));
    }

    public function test_a_node_password_replaced_over_a_plain_connection_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONFIDENTIALITY_REQUIRED);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::replace(
                'userPassword',
                self::NODE_PASSWORD . '-replaced',
            ),
        )));
    }

    public function test_a_node_password_generated_over_a_plain_connection_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONFIDENTIALITY_REQUIRED);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(new PasswordModifyRequest(
            self::NODE_DN,
            null,
            null,
        )));
    }

    public function test_a_node_binds_after_starttls_with_the_secret_generated_for_it_after_starttls(): void
    {
        $secret = $this->asManager(
            static function (LdapClient $manager): string {
                $response = $manager->sendAndReceive(new PasswordModifyRequest(
                    self::NODE_DN,
                    null,
                    null,
                ))->getResponse();

                return $response instanceof PasswordModifyResponse
                    ? (string) $response->getGeneratedPassword()
                    : '';
            },
            startTls: true,
        );

        self::assertSame(
            'dn:' . self::NODE_DN,
            $this->nodeClient(
                startTls: true,
                password: $secret,
            )->whoami(),
        );
    }

    public function test_a_sync_over_a_plain_connection_is_served_once_the_manager_lifts_the_requirement(): void
    {
        $this->changeSetting(
            'freeDSxReplicationConfidentiality',
            'FALSE',
        );

        self::assertNull($this->syncFailure($this->nodeClient(startTls: false)));
    }

    /**
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    /**
     * Runs a refresh, returning the refusal's code if any.
     */
    private function syncFailure(LdapClient $client): ?int
    {
        $sync = $client->syncRepl();
        $sync->request()
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();

        try {
            $sync->poll(static function (SyncEntryResult $result): void {});

            return null;
        } catch (OperationException $e) {
            return $e->getCode();
        } finally {
            $client->close();
        }
    }

    private function nodeClient(
        bool $startTls,
        string $password = self::NODE_PASSWORD,
    ): LdapClient {
        $client = $this->buildClient('tcp');

        if ($startTls) {
            $client->startTls();
        }
        $client->bind(
            self::NODE_DN,
            $password,
        );

        return $client;
    }

    private function changeSetting(
        string $attribute,
        string $value,
    ): void {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Replication->value,
            Change::replace(
                $attribute,
                $value,
            ),
        )));
        $this->waitForServerOutput('Server configuration reloaded');
    }
}
