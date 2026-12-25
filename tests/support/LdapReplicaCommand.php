<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\ReconnectBackoff;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\System\Files\AtomicFile;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\FileReplicationCheckpoint;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\InMemoryReplicationCheckpoint;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\ReplicationCheckpointInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ScramOptions;
use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Throwable;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Process\Process;
use Tests\Support\FreeDSx\Ldap\Server\Command\AdministrationOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\RunnerOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerOptionGroupInterface;
use Tests\Support\FreeDSx\Ldap\Server\Command\StorageOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\SingleCertificateMapper;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

/**
 * Runs a read-only replica of a provider it spawns locally, mirroring it over RFC 4533.
 */
final class LdapReplicaCommand extends Command
{
    use ConsoleOptionsTrait;

    /**
     * A subtree the provider hides from the replica's sync identity.
     */
    public const HIDDEN_FROM_SYNC = 'ou=hidden,ou=people,dc=foo,dc=bar';

    /**
     * Tests assert on forwarded bind state, so they should not wait a production drain for it.
     */
    private const FORWARD_INTERVAL = 0.05;

    private const FORWARD_INTERVAL_SETTING = 'freeDSxReplicationForwardInterval';

    private const DOWN_PROVIDER_BACKOFF = 0.5;

    private const SEED = __DIR__ . '/../resources/seed/sync-seed.ldif';

    private const SASL_SEED = __DIR__ . '/../resources/seed/server-sasl-seed.ldif';

    private const EXTERNAL_CA_CERT = __DIR__ . '/../resources/cert/test-cases/ext-ca.crt';

    protected function configure(): void
    {
        $this
            ->setName('ldap-replica')
            ->setDescription('Run a read-only replica of a locally spawned provider')
            ->addOption('transport', null, InputOption::VALUE_REQUIRED, 'The replica transport.', 'tcp')
            ->addOption('port', null, InputOption::VALUE_REQUIRED, 'The replica listen port.', (string) TestWorker::port())
            ->addOption(
                'provider-port',
                null,
                InputOption::VALUE_REQUIRED,
                'The provider listen port.',
                (string) TestWorker::port(TestWorker::OFFSET_PROVIDER),
            )
            ->addOption(
                'sasl',
                null,
                InputOption::VALUE_NONE,
                'Serve SASL PLAIN and SCRAM-SHA-256 binds, over passwords the provider stores recoverably.',
            )
            ->addOption(
                'external-identity',
                null,
                InputOption::VALUE_REQUIRED,
                'Serve SASL EXTERNAL over StartTLS, mapping the test client certificate (CN=extuser) to this DN.',
                '',
            )
            ->addOption(
                'report-account-lock',
                null,
                InputOption::VALUE_NONE,
                'Have the provider report a locked account in the password policy response control.',
            )
            ->addOption(
                'keep-provider-db',
                null,
                InputOption::VALUE_NONE,
                'Start the provider on the database a previous run left behind, without seeding it.',
            )
            ->addOption(
                'provider-changes',
                null,
                InputOption::VALUE_REQUIRED,
                'An LDIF changelog the provider replays before it starts listening.',
                '',
            )
            ->addOption(
                'sync-base',
                null,
                InputOption::VALUE_REQUIRED,
                'The base DN the replica syncs from; empty syncs from the root.',
                'dc=foo,dc=bar',
            )
            ->addOption(
                'provider-down',
                null,
                InputOption::VALUE_NONE,
                'Point the replica at a provider that is not running.',
            )
            ->addOption(
                'scripted-provider',
                null,
                InputOption::VALUE_REQUIRED,
                'Sync from a scripted provider playing this scenario class instead of a seeded server.',
                '',
            )
            ->addOption(
                'reconnect-backoff',
                null,
                InputOption::VALUE_REQUIRED,
                'The fixed delay in seconds between attempts to reach the provider.',
                '',
            )
            ->addOption(
                'forward-interval',
                null,
                InputOption::VALUE_REQUIRED,
                'The seconds between ppolicy-state forwarding polls, set on the provider\'s shared settings when one runs.',
                (string) self::FORWARD_INTERVAL,
            )
            ->addOption(
                'idle-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'The seconds the replica waits to hear from the provider before it reconnects.',
                (string) ConsumerConfig::DEFAULT_IDLE_TIMEOUT,
            )
            ->addOption(
                'provider-last-success-precision',
                null,
                InputOption::VALUE_REQUIRED,
                'The pwdLastSuccess precision of the provider, which the replica keeps at the default.',
                '',
            )
            ->addOption(
                'provider-min-bcrypt-cost',
                null,
                InputOption::VALUE_REQUIRED,
                'The least bcrypt cost the provider accepts for a node, which the replica keeps at the default.',
                '',
            )
            ->addOption(
                'checkpoint',
                null,
                InputOption::VALUE_REQUIRED,
                'A file the replica keeps its cookie in across restarts; empty keeps it in memory.',
                '',
            )
            ->addOption(
                'authenticated-administrators',
                null,
                InputOption::VALUE_NONE,
                'Make every authenticated account an administrator of the replica.',
            )
            ->addOption(
                'scram-bind',
                null,
                InputOption::VALUE_NONE,
                'Bind to the provider with SCRAM-SHA-256 as the replica node, which the provider then offers.',
            )
            ->addOption(
                'secure-upstream',
                null,
                InputOption::VALUE_NONE,
                'Reach the provider over StartTLS with its certificate verified, as a node changing its password must.',
            )
            ->addOption(
                'require-starttls',
                null,
                InputOption::VALUE_NONE,
                'Offer StartTLS and refuse a credential bind without it, in the replica\'s own initial settings.',
            );

        foreach ($this->optionGroups() as $group) {
            $group->define($this);
        }
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $options = $this->makeServerOptions($input);
        try {
            foreach ($this->optionGroups() as $group) {
                $group->apply(
                    $input,
                    $options,
                );
            }
        } catch (InvalidOptionException $e) {
            return $this->failOnInvalidOption(
                $e,
                $input,
                $output,
            );
        }

        if ($input->getOption('authenticated-administrators') === true) {
            $options->setAdministrators(Subject::authenticated());
        }

        if ($input->getOption('sasl') === true) {
            $options->setSaslMechanisms(
                ServerOptions::SASL_PLAIN,
                ServerOptions::SASL_SCRAM_SHA_256,
            );
        }

        $externalIdentity = $this->getStringOption(
            $input,
            'external-identity',
        );

        if ($externalIdentity !== '') {
            $this->serveExternal(
                $options,
                $externalIdentity,
            );
        }

        $this->storage()->prepareStorage($input);
        $this->replicateFromProvider(
            $input,
            $options,
        );
        (new LdapServer($options))->run();

        return Command::SUCCESS;
    }

    /**
     * @return list<ServerOptionGroupInterface>
     */
    private function optionGroups(): array
    {
        return [
            new RunnerOptionGroup(),
            new AdministrationOptionGroup(),
            $this->storage(),
        ];
    }

    private function storage(): StorageOptionGroup
    {
        return new StorageOptionGroup('replica.sqlite');
    }

    /**
     * Starts the provider unless the test wants it down, then points the replica at it.
     */
    private function replicateFromProvider(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $providerPort = $this->getIntOption(
            $input,
            'provider-port',
        );
        $providerDown = $input->getOption('provider-down') === true;
        if (!$providerDown) {
            $provider = $this->startProvider($this->providerCommand(
                $input,
                $providerPort,
                $options->getRunnerConfig()->getMode()->value,
            ));
            register_shutdown_function(static fn() => $provider->stop());
        }
        if (!$providerDown && $this->getStringOption($input, 'scripted-provider') === '') {
            $this->registerReplica(
                $providerPort,
                (float) $this->getStringOption(
                    $input,
                    'forward-interval',
                ),
            );
        }

        $options->setReplicationConfig(ReplicationConfig::forReplica(
            new NodeId(SyncOptionGroup::REPLICA_ID),
            $this->consumerConfig(
                $input,
                $providerPort,
                $providerDown,
            ),
        ));
    }

    /**
     * A client upgrades with StartTLS and presents the test certificate, which leaves plain connections open to tests.
     */
    private function serveExternal(
        ServerOptions $options,
        string $identity,
    ): void {
        TlsMode::StartTls->applyTo($options->getNetworkConfig());
        $options->getNetworkConfig()
            ->setSslValidateCert(true)
            ->setSslCaCert(self::EXTERNAL_CA_CERT);
        $options->setSaslMechanisms(ServerOptions::SASL_EXTERNAL);
        $options->setExternalCredentialMapper(new SingleCertificateMapper(
            'extuser',
            $identity,
        ));
    }

    private function makeServerOptions(InputInterface $input): ServerOptions
    {
        $network = (new NetworkConfig())
            ->setPort($this->getIntOption(
                $input,
                'port',
            ))
            ->setTransport($this->getStringOption(
                $input,
                'transport',
            ))
            ->setSocketAcceptTimeout(0.1)
            ->setShutdownTimeout(0);
        $requiresStartTls = $input->getOption('require-starttls') === true;

        if ($requiresStartTls) {
            TlsMode::StartTls->applyTo($network);
        }

        return (new ServerOptions(
            databaseConfig: new DatabaseConfig(
                new InMemoryStorageConfig(),
                ['dc=foo,dc=bar'],
            ),
            networkConfig: $network,
            // The only identity here allowed to read the replicated policy state.
            initialSettings: new InitialSettings(
                managerPassword: AuthOptionGroup::managerPassword(),
                auth: new AuthSettings(requireConfidentiality: $requiresStartTls
                    ? ConfidentialityRequirement::CredentialBind
                    : ConfidentialityRequirement::None),
                replication: new ReplicationSettings(forwardInterval: (float) $this->getStringOption(
                    $input,
                    'forward-interval',
                )),
            ),
        ))
            ->setOnServerReady(fn() => fwrite(
                STDOUT,
                'server starting...' . PHP_EOL,
            ));
    }

    private function replicaBind(InputInterface $input): BindRequest
    {
        if ($input->getOption('scram-bind') !== true) {
            return Operations::bind(
                SyncOptionGroup::REPLICA_DN,
                SyncOptionGroup::REPLICA_PASSWORD,
            );
        }

        return Operations::bindSasl(
            (new ScramOptions())
                ->setUsername(SyncOptionGroup::REPLICA_DN)
                ->setPassword(SyncOptionGroup::REPLICA_PASSWORD),
            MechanismName::SCRAM_SHA256,
        );
    }

    private function consumerConfig(
        InputInterface $input,
        int $providerPort,
        bool $providerDown,
    ): ConsumerConfig {
        $consumerConfig = new ConsumerConfig(
            (new ClientOptions())
                ->setServers(['127.0.0.1'])
                ->setPort($providerPort)
                ->setBaseDn($this->getStringOption(
                    $input,
                    'sync-base',
                )),
            $this->checkpoint($input),
        );
        $consumerConfig->setBind($this->replicaBind($input));
        $consumerConfig->setIdleTimeout($this->getIntOption(
            $input,
            'idle-timeout',
        ));
        // Most tests reach the primary over plaintext loopback, which the secure-by-default requirement refuses.
        $isSecure = $input->getOption('secure-upstream') === true;
        $consumerConfig
            ->setUseStartTls($isSecure)
            ->setRequireUpstreamConfidentiality($isSecure);

        if ($isSecure) {
            $consumerConfig->getPrimary()
                ->setSslCaCert(TlsMode::SSL_CERT);
        }

        $this->applyReconnectBackoff(
            $input,
            $consumerConfig,
            $providerDown,
        );

        return $consumerConfig;
    }

    private function checkpoint(InputInterface $input): ReplicationCheckpointInterface
    {
        $path = $this->getStringOption(
            $input,
            'checkpoint',
        );

        return $path === ''
            ? new InMemoryReplicationCheckpoint()
            : new FileReplicationCheckpoint(AtomicFile::fromPath($path));
    }

    private function applyReconnectBackoff(
        InputInterface $input,
        ConsumerConfig $consumerConfig,
        bool $providerDown,
    ): void {
        $backoff = $this->getStringOption(
            $input,
            'reconnect-backoff',
        );
        if ($backoff === '' && $providerDown) {
            // Tests wait on each failed attempt, so they should not wait a production backoff between them.
            $backoff = (string) self::DOWN_PROVIDER_BACKOFF;
        }
        if ($backoff === '') {
            return;
        }

        $consumerConfig->setReconnectBackoff(new ReconnectBackoff(
            (float) $backoff,
            (float) $backoff,
        ));
    }

    /**
     * @return list<string>
     */
    private function providerArgs(InputInterface $input): array
    {
        // SCRAM on the replica needs a password stored recoverably, which only the SASL seed holds.
        $seed = $input->getOption('sasl') === true
            ? self::SASL_SEED
            : self::SEED;
        $args = $input->getOption('keep-provider-db') === true
            ? ['--keep-db']
            : ['--seed=' . $seed];
        // The manager registers this replica once the provider serves, under the lockout policy the replica takes from it.
        $args[] = '--manager';
        $args[] = '--lockout-policy';
        $args[] = '--deny-replica-forward=dc=other,dc=test';

        // The provider's password section reaches the replica, which serves it in place of its own options.
        if ($input->getOption('report-account-lock') === true) {
            $args[] = '--report-account-lock';
        }
        if ($input->getOption('scram-bind') === true) {
            $args[] = '--sasl';
        }

        $changes = $this->getStringOption(
            $input,
            'provider-changes',
        );
        if ($changes !== '') {
            $args[] = '--changes=' . $changes;
        }

        $precision = $this->getStringOption(
            $input,
            'provider-last-success-precision',
        );
        if ($precision !== '') {
            $args[] = '--last-success-precision=' . $precision;
        }

        $minBcryptCost = $this->getStringOption(
            $input,
            'provider-min-bcrypt-cost',
        );
        if ($minBcryptCost !== '') {
            $args[] = '--min-bcrypt-cost=' . $minBcryptCost;
        }

        return $args;
    }

    /**
     * @return list<string>
     */
    private function providerCommand(
        InputInterface $input,
        int $providerPort,
        string $runner,
    ): array {
        $scenario = $this->getStringOption(
            $input,
            'scripted-provider',
        );
        if ($scenario !== '') {
            return [
                'php',
                '-dpcov.enabled=0',
                __DIR__ . '/../bin/ldap-sync-provider.php',
                '--port=' . $providerPort,
                '--scenario=' . $scenario,
            ];
        }

        return [
            'php',
            '-dpcov.enabled=0',
            __DIR__ . '/../bin/ldap-server.php',
            '--transport=tcp',
            '--port=' . $providerPort,
            '--runner=' . $runner,
            '--storage=sqlite',
            '--allow-sync',
            '--hide-from-sync=' . self::HIDDEN_FROM_SYNC,
            ...$this->providerArgs($input),
        ];
    }

    /**
     * Registers this replica as a read-only node and gives the provider the forward interval the replica will adopt.
     *
     * @throws OperationException
     */
    private function registerReplica(
        int $providerPort,
        float $forwardInterval,
    ): void {
        $manager = new LdapClient((new ClientOptions())
            ->setServers(['127.0.0.1'])
            ->setPort($providerPort));

        try {
            $manager->bind(
                AuthOptionGroup::MANAGER_DN,
                AuthOptionGroup::MANAGER_PASSWORD,
            );
        } catch (Throwable $e) {
            throw new RuntimeException(
                'The manager could not bind to the provider to register the replica.',
                0,
                $e,
            );
        }

        try {
            $this->createRegistration($manager);
            $manager->sendAndReceive(Operations::modify(
                ConfigDn::Replication->value,
                Change::replace(
                    self::FORWARD_INTERVAL_SETTING,
                    (string) max(
                        1,
                        (int) round($forwardInterval * 1000),
                    ),
                ),
            ));
        } finally {
            $manager->unbind();
        }
    }

    /**
     * Creates the replica's node entry, which a provider kept from an earlier run already has.
     *
     * @throws OperationException
     */
    private function createRegistration(LdapClient $manager): void
    {
        try {
            $manager->create(NodeFixture::registration(
                SyncOptionGroup::REPLICA_DN,
                SyncOptionGroup::REPLICA_PASSWORD,
            ));
        } catch (OperationException $e) {
            if ($e->getCode() !== ResultCode::ENTRY_ALREADY_EXISTS) {
                throw $e;
            }
        }
    }

    /**
     * @param list<string> $command
     */
    private function startProvider(array $command): Process
    {
        $provider = new Process($command);
        $provider->start();

        $deadline = microtime(true) + 10.0;
        while ($provider->isRunning()) {
            if (str_contains($provider->getOutput(), 'server starting...')) {
                break;
            }

            if (microtime(true) >= $deadline) {
                break;
            }

            usleep(50_000);
        }

        return $provider;
    }
}
