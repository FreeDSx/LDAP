<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Backend\Auth\ManagerIdentity;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\ReconnectBackoff;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\Process\Process;
use Tests\Support\FreeDSx\Ldap\Logging\StdoutLogger;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;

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

    private const DOWN_PROVIDER_BACKOFF = 0.5;

    private const SEED = __DIR__ . '/../resources/seed/sync-seed.ldif';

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
            ->addOption('runner', null, InputOption::VALUE_REQUIRED, 'The server runner (pcntl/swoole).', 'pcntl')
            ->addOption('forward', null, InputOption::VALUE_NONE, 'Enable ppolicy-state forwarding to the provider.')
            ->addOption(
                'report-account-lock',
                null,
                InputOption::VALUE_NONE,
                'Report a locked account in the password policy response control.',
            )
            ->addOption(
                'keep-replica-db',
                null,
                InputOption::VALUE_NONE,
                'Start the replica on the database a previous run left behind.',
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
                'The seconds between ppolicy-state forwarding polls.',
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
                'monitor',
                null,
                InputOption::VALUE_NONE,
                'Serve the cn=monitor entry to the manager.',
            )
            ->addOption(
                'log',
                null,
                InputOption::VALUE_NONE,
                'Write the server log to stdout.',
            )
            ->addOption(
                'workers',
                null,
                InputOption::VALUE_REQUIRED,
                'The Swoole worker processes to serve with.',
                '1',
            )
            ->addOption(
                'reload-flag-file',
                null,
                InputOption::VALUE_REQUIRED,
                'On SIGHUP, re-read this file and advertise a Root DSE altServer when it contains "reloaded".',
                '',
            );
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $io = new SymfonyStyle($input, $output);
        $transport = $this->getStringOption($input, 'transport');
        $port = (int) $this->getStringOption($input, 'port');
        $providerPort = (int) $this->getStringOption($input, 'provider-port');
        $runner = $this->getStringOption($input, 'runner');

        if (!in_array($runner, ['pcntl', 'swoole'], true)) {
            $io->error("Invalid --runner value: {$runner}. Expected one of: pcntl, swoole.");

            return Command::FAILURE;
        }

        $providerDown = $input->getOption('provider-down') === true;
        if (!$providerDown) {
            $provider = $this->startProvider($this->providerCommand(
                $input,
                $providerPort,
                $runner,
            ));
            register_shutdown_function(static fn() => $provider->stop());
        }

        $consumerConfig = new ConsumerConfig(
            (new ClientOptions())
                ->setServers(['127.0.0.1'])
                ->setPort($providerPort)
                ->setBaseDn($this->getStringOption(
                    $input,
                    'sync-base',
                )),
        );
        $consumerConfig->setBind(Operations::bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        ));
        $consumerConfig->setForwardInterval((float) $this->getStringOption(
            $input,
            'forward-interval',
        ));
        $consumerConfig->setIdleTimeout((int) $this->getStringOption(
            $input,
            'idle-timeout',
        ));
        // The test primary is plaintext loopback, so the secure-by-default upstream requirement is relaxed here.
        $consumerConfig->setRequireUpstreamConfidentiality(false);
        $backoff = $this->getStringOption(
            $input,
            'reconnect-backoff',
        );
        if ($backoff === '' && $providerDown) {
            // Tests wait on each failed attempt, so they should not wait a production backoff between them.
            $backoff = (string) self::DOWN_PROVIDER_BACKOFF;
        }
        if ($backoff !== '') {
            $consumerConfig->setReconnectBackoff(new ReconnectBackoff(
                (float) $backoff,
                (float) $backoff,
            ));
        }

        $network = (new NetworkConfig())
            ->setPort($port)
            ->setTransport($transport)
            ->setSocketAcceptTimeout(0.1)
            ->setShutdownTimeout(0);

        $policy = new PasswordPolicy(
            lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            ),
        );

        $options = (new ServerOptions(
            databaseConfig: new DatabaseConfig(
                $this->createReplicaStorageConfig($input->getOption('keep-replica-db') === true),
                ['dc=foo,dc=bar'],
            ),
            networkConfig: $network,
            runnerConfig: new RunnerConfig(
                $runner === 'swoole' ? RunnerMode::Swoole : RunnerMode::Pcntl,
                (int) $this->getStringOption(
                    $input,
                    'workers',
                ),
            ),
            replicationConfig: ReplicationConfig::forReplica($consumerConfig),
            passwordConfig: (new PasswordConfig())
                ->setPolicy($policy)
                ->setReportAccountLock($input->getOption('report-account-lock') === true),
        ))
            // The only identity here allowed to read the replicated policy state.
            ->setManager(new ManagerIdentity(
                new Dn(AuthOptionGroup::MANAGER_DN),
                '{SHA}' . base64_encode(sha1(
                    AuthOptionGroup::MANAGER_PASSWORD,
                    true,
                )),
            ))
            ->setMonitorEnabled($input->getOption('monitor') === true)
            ->setLogger($input->getOption('log') === true ? new StdoutLogger() : null)
            ->setOnServerReady(fn() => fwrite(
                STDOUT,
                'server starting...' . PHP_EOL,
            ));

        $reloadFlagFile = $this->getStringOption(
            $input,
            'reload-flag-file',
        );
        if ($reloadFlagFile !== '') {
            $options->setConfigReloader(new FileFlagConfigReloader($reloadFlagFile));
        }

        (new LdapServer($options))->run();

        return Command::SUCCESS;
    }

    /**
     * @return list<string>
     */
    private function providerArgs(InputInterface $input): array
    {
        $args = $input->getOption('keep-provider-db') === true
            ? ['--keep-db']
            : ['--seed=' . self::SEED];

        $changes = $this->getStringOption(
            $input,
            'provider-changes',
        );
        if ($changes !== '') {
            $args[] = '--changes=' . $changes;
        }

        if ($input->getOption('forward') === true) {
            $args[] = '--allow-ppolicy-forward';
            $args[] = '--manager';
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

    private function createReplicaStorageConfig(bool $keepDb): PdoConfig
    {
        $dbPath = TestWorker::path('replica.sqlite');

        if ($keepDb) {
            return PdoConfig::forSqlite($dbPath);
        }

        foreach ([$dbPath, $dbPath . '-wal', $dbPath . '-shm'] as $path) {
            if (file_exists($path)) {
                unlink($path);
            }
        }

        return PdoConfig::forSqlite($dbPath);
    }
}
