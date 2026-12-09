<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Ldif\Output\FileLdifOutput;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Backend\Auth\ManagerIdentity;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRule;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRules;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\Replication\ProviderConfig;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Logging\StdoutLogger;
use Tests\Support\FreeDSx\Ldap\Server\FailingAcceptSocketServerFactory;
use Tests\Support\FreeDSx\Ldap\Server\Process\Child\FailingChildForker;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;
use PDO;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

use function Swoole\Coroutine\run;

final class LdapServerCommand extends Command
{
    use ConsoleOptionsTrait;

    public const MANAGER_DN = 'cn=manager';

    public const MANAGER_PASSWORD = 'manager-pass';

    /**
     * Tests assert on replicated state, so they should not wait a production poll for it.
     */
    private const SYNC_POLL_INTERVAL = 0.05;

    /**
     * Writes are denied by default, so tests that write bind as this identity.
     */
    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const SEED_LDIF = __DIR__ . '/../resources/seed/server-seed.ldif';

    private const SASL_SEED_LDIF = __DIR__ . '/../resources/seed/server-sasl-seed.ldif';

    private const SSL_KEY = __DIR__ . '/../resources/cert/test-cases/server.key';

    private const SSL_CERT = __DIR__ . '/../resources/cert/test-cases/server.crt';

    private const EXTERNAL_CA_CERT = __DIR__ . '/../resources/cert/test-cases/ext-ca.crt';

    private const VALID_STORAGE = ['memory', 'sqlite', 'mysql'];

    protected function configure(): void
    {
        $this
            ->setName('ldap-server')
            ->setDescription('Run the test LDAP server')
            ->addOption(
                'transport',
                null,
                InputOption::VALUE_REQUIRED,
                'Transport type (tcp, ssl, unix)',
                'tcp',
            )
            ->addOption(
                'port',
                null,
                InputOption::VALUE_REQUIRED,
                'Port to listen on',
                (string) TestWorker::port(),
            )
            ->addOption(
                'runner',
                null,
                InputOption::VALUE_REQUIRED,
                'Server runner (pcntl, swoole)',
                'pcntl',
            )
            ->addOption(
                'storage',
                null,
                InputOption::VALUE_REQUIRED,
                'Storage adapter (' . implode(', ', self::VALID_STORAGE) . ')',
                'sqlite',
            )
            ->addOption(
                'sqlite-heap-limit',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes of native memory SQLite may hold in the server process; no limit when omitted',
                '',
            )
            ->addOption(
                'entries',
                null,
                InputOption::VALUE_REQUIRED,
                'Number of extra entries to seed (used to test paging)',
                '0',
            )
            ->addOption(
                'entry-padding',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes of description added to each extra entry, so a search can outgrow the socket buffers',
                '0',
            )
            ->addOption(
                'fail-fork',
                null,
                InputOption::VALUE_REQUIRED,
                'Fail this numbered connection fork (counted from 1) without forking, under pcntl; 0 for none',
                '0',
            )
            ->addOption(
                'fail-accept',
                null,
                InputOption::VALUE_REQUIRED,
                'Fail this many accepts in each accepting process before accepting for real; 0 for none',
                '0',
            )
            ->addOption(
                'write-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds a write may stall before the connection is closed; the library default when omitted',
                '',
            )
            ->addOption(
                'request-read-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds a request may take to finish arriving; the library default when omitted',
                '',
            )
            ->addOption(
                'max-held-request-size',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes of requests one process holds at once (0 = no limit); the library default when omitted',
                '',
            )
            ->addOption(
                'max-request-size',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes one request may take (0 = no limit); the library default when omitted',
                '',
            )
            ->addOption(
                'max-request-elements',
                null,
                InputOption::VALUE_REQUIRED,
                'ASN.1 elements one request may hold (0 = no limit); the library default when omitted',
                '',
            )
            ->addOption(
                'shutdown-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds children are given to end gracefully before they are killed (0 kills them at once)',
                '0',
            )
            ->addOption(
                'max-connections',
                null,
                InputOption::VALUE_REQUIRED,
                'Concurrent connections the whole server accepts (0 = no limit); the library default when omitted',
                '',
            )
            ->addOption(
                'ssl-handshake-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds a TLS handshake may take before the connection is dropped',
                '5',
            )
            ->addOption(
                'max-search-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'Maximum entries examined per search before adminLimitExceeded (0 = no limit)',
                '5000',
            )
            ->addOption(
                'max-search-paged-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'Lookthrough cap for paged searches (0 = fall back to the regular lookthrough)',
                '0',
            )
            ->addOption(
                'max-paging-sessions',
                null,
                InputOption::VALUE_REQUIRED,
                'Unfinished paged searches a connection may hold before the least recent is discarded (0 = no cap)',
                '25',
            )
            ->addOption(
                'authenticated-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'When > 0, a per-identity rule giving authenticated identities this lookthrough',
                '0',
            )
            ->addOption(
                'sasl',
                null,
                InputOption::VALUE_NONE,
                'Enable SASL mechanisms with plaintext-password storage',
            )
            ->addOption(
                'workers',
                null,
                InputOption::VALUE_REQUIRED,
                'Swoole worker processes to accept on; more than one uses the pooled runner',
                '1',
            )
            ->addOption(
                'monitor',
                null,
                InputOption::VALUE_NONE,
                'Serve the cn=monitor entry',
            )
            ->addOption(
                'log',
                null,
                InputOption::VALUE_NONE,
                'Write server log messages to stdout, so a test can wait on one instead of sleeping',
            )
            ->addOption(
                'allow-anonymous',
                null,
                InputOption::VALUE_NONE,
                'Allow anonymous bind',
            )
            ->addOption(
                'allow-anonymous-writes',
                null,
                InputOption::VALUE_NONE,
                'Let an anonymous session write below dc=foo,dc=bar',
            )
            ->addOption(
                'require-confidentiality',
                null,
                InputOption::VALUE_REQUIRED,
                'Refuse unprotected connections: none, bind (credential-bearing binds), or all (every operation)',
                'none',
            )
            ->addOption(
                'external',
                null,
                InputOption::VALUE_NONE,
                'Enable SASL EXTERNAL with client-certificate validation (implies TLS)',
            )
            ->addOption(
                'external-allow-proxy',
                null,
                InputOption::VALUE_NONE,
                'Grant the EXTERNAL cert identity (cn=extuser) the Proxied Authorization control over dc=foo,dc=bar',
            )
            ->addOption(
                'allow-sync',
                null,
                InputOption::VALUE_NONE,
                'Grant cn=user the (privileged) content-sync control over dc=foo,dc=bar, dc=other,dc=test and the root',
            )
            ->addOption(
                'no-provider',
                null,
                InputOption::VALUE_NONE,
                'Serve without acting as a content synchronization provider',
            )
            ->addOption(
                'hide-from-sync',
                null,
                InputOption::VALUE_REQUIRED,
                'A subtree cn=user, the sync identity, may not search or compare',
            )
            ->addOption(
                'allow-ppolicy-forward',
                null,
                InputOption::VALUE_NONE,
                'Enable password policy with lockout and grant cn=user the privileged ppolicy-state forward extended op',
            )
            ->addOption(
                'manager',
                null,
                InputOption::VALUE_NONE,
                'Configure a break-glass manager identity (cn=manager) so tests can reset passwords',
            )
            ->addOption(
                'seed',
                null,
                InputOption::VALUE_REQUIRED,
                'Load directory data from an LDIF file via LdapServer::seed() instead of the built-in entries',
                '',
            )
            ->addOption(
                'keep-db',
                null,
                InputOption::VALUE_NONE,
                'Serve the sqlite database a previous run left behind, without seeding it',
            )
            ->addOption(
                'changes',
                null,
                InputOption::VALUE_REQUIRED,
                'After seeding, replay an LDIF changelog file via LdapServer::applyChanges()',
                '',
            )
            ->addOption(
                'dump',
                null,
                InputOption::VALUE_REQUIRED,
                'After seeding/applying changes, dump the directory to an LDIF file via LdapServer::dump()',
                '',
            )
            ->addOption(
                'reload-flag-file',
                null,
                InputOption::VALUE_REQUIRED,
                'On SIGHUP, re-read this file and enable anonymous bind when it contains "allow-anonymous"',
                '',
            )
            ->addOption(
                'journal-retention',
                null,
                InputOption::VALUE_REQUIRED,
                'Keep at most this many change-journal records, which runs the periodic retention sweep',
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
        $storageType = $this->getStringOption($input, 'storage');
        $sqliteHeapLimit = $this->getStringOption($input, 'sqlite-heap-limit');
        $runner = $this->getStringOption($input, 'runner');
        $entryCount = (int) $this->getStringOption($input, 'entries');
        $sasl = $input->getOption('sasl') === true;
        $external = $input->getOption('external') === true;
        $allowAnonymous = $input->getOption('allow-anonymous') === true;
        $seedFile = $this->getStringOption($input, 'seed');
        $changesFile = $this->getStringOption($input, 'changes');
        $keepDb = $input->getOption('keep-db') === true;
        $dumpFile = $this->getStringOption($input, 'dump');
        $reloadFlagFile = $this->getStringOption($input, 'reload-flag-file');
        $useSsl = false;

        if (!in_array($storageType, self::VALID_STORAGE, true)) {
            $io->error("Invalid --storage value: {$storageType}. Expected one of: " . implode(', ', self::VALID_STORAGE) . '.');

            return Command::FAILURE;
        }

        if (!in_array($runner, ['pcntl', 'swoole'], true)) {
            $io->error("Invalid --runner value: {$runner}. Expected one of: pcntl, swoole.");

            return Command::FAILURE;
        }

        if ($transport === 'ssl') {
            $transport = 'tcp';
            $useSsl = true;
        }

        $confidentiality = match ($this->getStringOption($input, 'require-confidentiality')) {
            'bind' => ConfidentialityRequirement::CredentialBind,
            'all' => ConfidentialityRequirement::AllOperations,
            default => ConfidentialityRequirement::None,
        };

        $entries = [];

        if ($external) {
            // Subject "/DC=bar/DC=foo/CN=extuser" maps (reversed) to this DN via SubjectDnCredentialMapper.
            $entries[] = Entry::fromArray(
                'cn=extuser,dc=foo,dc=bar',
                [
                    'cn' => 'extuser',
                    'objectClass' => 'inetOrgPerson',
                    'sn' => 'External',
                ],
            );
        }

        $padding = str_repeat(
            'x',
            (int) $this->getStringOption($input, 'entry-padding'),
        );
        for ($i = 1; $i <= $entryCount; $i++) {
            $attributes = [
                'cn' => "entry-{$i}",
                'objectClass' => 'inetOrgPerson',
                'sn' => 'Entry',
                // Must be a type the schema defines, or every assertion on it is Undefined (RFC 4511 4.5.1.7).
                'employeeNumber' => (string) $i,
            ];
            if ($padding !== '') {
                $attributes['description'] = $padding;
            }
            $entries[] = Entry::fromArray(
                "cn=entry-{$i},dc=foo,dc=bar",
                $attributes,
            );
        }

        $network = (new NetworkConfig())
            ->setPort($port)
            ->setTransport($transport)
            ->setUnixSocket(TestWorker::path('ldap.socket'))
            ->setSslCert(self::SSL_CERT)
            ->setSslCertKey(self::SSL_KEY)
            ->setUseSsl($useSsl)
            ->setSocketAcceptTimeout(0.1)
            ->setSslHandshakeTimeout((int) $this->getStringOption($input, 'ssl-handshake-timeout'))
            ->setShutdownTimeout((int) $this->getStringOption($input, 'shutdown-timeout'));

        $maxConnections = $this->getStringOption($input, 'max-connections');
        if ($maxConnections !== '') {
            $network->setMaxConnections((int) $maxConnections);
        }

        $writeTimeout = $this->getStringOption($input, 'write-timeout');
        if ($writeTimeout !== '') {
            $network->setWriteTimeout((int) $writeTimeout);
        }
        $requestReadTimeout = $this->getStringOption($input, 'request-read-timeout');
        if ($requestReadTimeout !== '') {
            $network->setRequestReadTimeout((int) $requestReadTimeout);
        }
        $maxHeldRequestSize = $this->getStringOption($input, 'max-held-request-size');
        if ($maxHeldRequestSize !== '') {
            $network->setMaxHeldRequestSize((int) $maxHeldRequestSize);
        }
        $maxRequestSize = $this->getStringOption($input, 'max-request-size');
        if ($maxRequestSize !== '') {
            $network->setMaxRequestSize((int) $maxRequestSize);
        }
        $maxRequestElements = $this->getStringOption($input, 'max-request-elements');
        if ($maxRequestElements !== '') {
            $network->setMaxRequestElements((int) $maxRequestElements);
        }

        $options = (new ServerOptions(
            new DatabaseConfig(
                $this->createStorageConfig(
                    $storageType,
                    $keepDb,
                    $sqliteHeapLimit,
                ),
                [
                    'dc=foo,dc=bar',
                    'dc=other,dc=test',
                    'o=added',
                ],
            ),
            $network,
        ))
            ->setRunnerConfig(new RunnerConfig(
                $runner === 'swoole' ? RunnerMode::Swoole : RunnerMode::Pcntl,
                (int) $this->getStringOption($input, 'workers'),
            ))
            ->setAllowAnonymous($allowAnonymous)
            ->setRequireConfidentiality($confidentiality)
            ->setMonitorEnabled($input->getOption('monitor') === true)
            ->setLogger($input->getOption('log') === true ? new StdoutLogger() : null)
            ->setAdministrators(Subject::dn(self::ADMIN_DN))
            ->setOnServerReady(fn() => fwrite(
                STDOUT,
                'server starting...' . PHP_EOL,
            ));
        $options->getSearchLimitsConfig()
            ->setMaxSearchLookthrough($this->getCountOption(
                $input,
                'max-search-lookthrough',
            ))
            ->setMaxSearchPagedLookthrough($this->getCountOption(
                $input,
                'max-search-paged-lookthrough',
            ))
            ->setMaxPagingSessions($this->getCountOption(
                $input,
                'max-paging-sessions',
            ));

        if ($input->getOption('no-provider') !== true) {
            $options->setReplicationConfig(ReplicationConfig::forProvider(
                (new ProviderConfig())->setPollInterval(self::SYNC_POLL_INTERVAL),
            ));
        }

        $authenticatedLookthrough = (int) $this->getStringOption($input, 'authenticated-lookthrough');
        if ($authenticatedLookthrough > 0) {
            $rules = (new SearchLimitRules())->withRules(
                SearchLimitRule::for(
                    Subject::authenticated(),
                    new SearchLimits(maxSearchLookthrough: $authenticatedLookthrough),
                ),
            );
            $options->getSearchLimitsConfig()
                ->setSearchLimitRules($rules);
        }

        if ($reloadFlagFile !== '') {
            $options->setConfigReloader(new FileFlagConfigReloader($reloadFlagFile));
        }

        $journalRetention = $this->getStringOption(
            $input,
            'journal-retention',
        );
        if ($journalRetention !== '') {
            $options->setChangeJournalConfig(new ChangeJournalConfig(
                new RetentionPolicy(maxRecords: (int) $journalRetention),
            ));
        }

        $container = Container::forServer(
            $options,
            $this->makeScriptedFailures(
                $input,
                $options,
            ),
        );
        $server = new LdapServer(
            $options,
            $container,
        );
        if ($sasl) {
            $options->setSaslMechanisms(
                ServerOptions::SASL_PLAIN,
                ServerOptions::SASL_CRAM_MD5,
                ServerOptions::SASL_SCRAM_SHA_256,
            );
        }

        if ($external) {
            $options->getNetworkConfig()
                ->setSslValidateCert(true)
                ->setSslCaCert(self::EXTERNAL_CA_CERT);
            $options->setSaslMechanisms(ServerOptions::SASL_EXTERNAL);
        }

        if ($external && $input->getOption('external-allow-proxy') === true) {
            $options->setAclRules(
                $options->getAclRules()->appendControlRules(ControlRule::allow(
                    Subject::dn('cn=extuser,dc=foo,dc=bar'),
                    Target::subtree('dc=foo,dc=bar'),
                    Control::OID_PROXY_AUTHORIZATION,
                )),
            );
        }

        if ($input->getOption('allow-anonymous-writes') === true) {
            $options
                ->setRequireAuthentication(false)
                ->setAclRules($options->getAclRules()->withFullAccess(
                    Subject::anonymous(),
                    Target::subtree('dc=foo,dc=bar'),
                ));
        }

        if ($input->getOption('allow-sync') === true) {
            $options->setAclRules(
                $options->getAclRules()->appendControlRules(
                    ControlRule::allow(
                        Subject::dn('cn=user,dc=foo,dc=bar'),
                        Target::subtree('dc=foo,dc=bar'),
                        Control::OID_SYNC_REQUEST,
                    ),
                    ControlRule::allow(
                        Subject::dn('cn=user,dc=foo,dc=bar'),
                        Target::subtree('dc=other,dc=test'),
                        Control::OID_SYNC_REQUEST,
                    ),
                    ControlRule::allow(
                        Subject::dn('cn=user,dc=foo,dc=bar'),
                        Target::dn(''),
                        Control::OID_SYNC_REQUEST,
                    ),
                ),
            );
        }

        $hiddenFromSync = $this->getStringOption(
            $input,
            'hide-from-sync',
        );
        if ($hiddenFromSync !== '') {
            $options->setAclRules(
                $options->getAclRules()->prependOperationRules(OperationRule::deny(
                    Subject::dn('cn=user,dc=foo,dc=bar'),
                    Target::subtree($hiddenFromSync),
                    OperationType::Search,
                    OperationType::Compare,
                )),
            );
        }

        if ($input->getOption('allow-ppolicy-forward') === true) {
            $policy = new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 2,
                ),
            );

            $options->getPasswordConfig()
                ->setPolicy($policy);
            $options
                ->setAclRules(
                    $options->getAclRules()
                        ->appendExtendedOperationRules(
                            ExtendedOperationRule::allow(
                                Subject::dn('cn=user,dc=foo,dc=bar'),
                                ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
                            ),
                        )
                        // Matches the base the replica syncs, so the forward reaches exactly what it replicates.
                        ->prependAttributeRules(
                            AttributeRule::allow(
                                Subject::dn('cn=user,dc=foo,dc=bar'),
                                Target::subtree('dc=foo,dc=bar'),
                                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
                            )->forWrite(),
                        ),
                );
        }

        if ($input->getOption('manager') === true) {
            $options->setManager(new ManagerIdentity(
                new Dn(self::MANAGER_DN),
                '{SHA}' . base64_encode(sha1(self::MANAGER_PASSWORD, true)),
            ));
        }

        $fixedSeed = $sasl
            ? self::SASL_SEED_LDIF
            : self::SEED_LDIF;

        $loadData = function () use ($server, $seedFile, $fixedSeed, $entries, $changesFile, $dumpFile, $keepDb): void {
            if (!$keepDb) {
                $server->seed(new FileLdifLoader($seedFile !== '' ? $seedFile : $fixedSeed));
            }

            // Validation is skipped, since these carry synthetic attributes the configured schema does not cover.
            if (!$keepDb && $entries !== []) {
                $server->seedEntries(
                    $entries,
                    (new SeedOptions())->setIgnoreValidation(true),
                );
            }

            if ($changesFile !== '') {
                $server->applyChanges(new FileLdifLoader($changesFile));
            }

            if ($dumpFile !== '') {
                $server->dump(new FileLdifOutput($dumpFile));
            }
        };

        if ($runner === 'swoole') {
            run($loadData);
        } else {
            $loadData();
        }

        $server->run();

        return Command::SUCCESS;
    }

    /**
     * Swaps in the collaborators that fail forks or accepts on cue.
     *
     * @return array<class-string, object>
     */
    private function makeScriptedFailures(
        InputInterface $input,
        ServerOptions $options,
    ): array {
        $instances = [];
        $failFork = (int) $this->getStringOption(
            $input,
            'fail-fork',
        );
        if ($failFork > 0) {
            $instances[ChildForker::class] = new FailingChildForker($failFork);
        }

        $failAccept = (int) $this->getStringOption(
            $input,
            'fail-accept',
        );
        if ($failAccept > 0) {
            $runnerConfig = $options->getRunnerConfig();
            $instances[SocketServerFactory::class] = new FailingAcceptSocketServerFactory(
                network: $options->getNetworkConfig(),
                runner: $runnerConfig->getMode(),
                eventLogger: new EventLogger(
                    $options->getLogger(),
                    $options->getEventLogPolicy(),
                ),
                reusePort: $runnerConfig->getMode() === RunnerMode::Swoole && $runnerConfig->resolvedWorkers() > 1,
                failingAccepts: $failAccept,
            );
        }

        return $instances;
    }

    private function createStorageConfig(
        string $storageType,
        bool $keepDb,
        string $sqliteHeapLimit,
    ): StorageConfigInterface {
        if ($storageType === 'sqlite') {
            return $this->withSqliteHeapLimit(
                $this->createSqliteConfig($keepDb),
                $sqliteHeapLimit,
            );
        }

        if ($storageType === 'mysql') {
            $dsn = getenv('MYSQL_DSN') ?: 'mysql:host=127.0.0.1;port=3306;dbname=freedsx';
            $user = getenv('MYSQL_USER') ?: 'root';
            $password = getenv('MYSQL_PASSWORD') ?: 'root';

            $cleanup = new PDO(
                $dsn,
                $user,
                $password,
                [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION],
            );
            $cleanup->exec('DROP TABLE IF EXISTS ldap_replica_pwpolicy_state');
            $cleanup->exec('DROP TABLE IF EXISTS entry_attribute_trigrams');
            $cleanup->exec('DROP TABLE IF EXISTS entry_attribute_values');
            $cleanup->exec('DROP TABLE IF EXISTS entry_attribute_links');
            $cleanup->exec('DROP TABLE IF EXISTS entry_link_pending');
            $cleanup->exec('DROP TABLE IF EXISTS entry_link_deferred');
            $cleanup->exec('DROP TABLE IF EXISTS entries');
            $cleanup->exec('DROP TABLE IF EXISTS ldap_change_journal');
            $cleanup->exec('DROP TABLE IF EXISTS ldap_change_journal_seq');
            $cleanup->exec('DROP TABLE IF EXISTS ldap_schema_version');
            unset($cleanup);

            return PdoConfig::forMysql($dsn, $user, $password);
        }

        return new InMemoryStorageConfig();
    }

    private function createSqliteConfig(bool $keepDb): PdoConfig
    {
        $dbPath = TestWorker::path('server.sqlite');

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

    /**
     * The limit applies to the whole server process, and SQLite lets no later statement raise it.
     */
    private function withSqliteHeapLimit(
        PdoConfig $config,
        string $heapLimit,
    ): PdoConfig {
        if ($heapLimit === '') {
            return $config;
        }

        return $config->setSessionStatements([
            ...$config->getSessionStatements(),
            'PRAGMA hard_heap_limit = ' . (int) $heapLimit,
        ]);
    }
}
