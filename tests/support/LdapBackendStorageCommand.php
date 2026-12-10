<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Backend\Auth\ManagerIdentity;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;
use FreeDSx\Ldap\Schema\LdifSchemaSource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Config\Replication\ProviderConfig;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\JsonLinesAuditSink;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\System\Files\AppendOnlyFile;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use InvalidArgumentException;
use PDO;
use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Tests\Support\FreeDSx\Ldap\Logging\StdoutLogger;
use Tests\Support\FreeDSx\Ldap\Seed\SeedDn;
use Tests\Support\FreeDSx\Ldap\Seed\SeedEntryGeneratorInterface;
use Tests\Support\FreeDSx\Ldap\Seed\SeedProfile;

final class LdapBackendStorageCommand extends Command
{
    use ConsoleOptionsTrait;

    public const MANAGER_DN = 'cn=manager';

    public const MANAGER_PASSWORD = 'manager-pass';

    public const ROOT_DN = 'dc=foo,dc=bar';

    /**
     * Holds ModifyDn without administrator rights, so a rename it performs is held to the per-entry rules.
     */
    public const MOVER_DN = 'cn=mover,dc=foo,dc=bar';

    public const MOVER_PASSWORD = '12345';

    /**
     * Holds cn=mover and is named only by the relocation grant.
     */
    public const MOVERS_GROUP_DN = 'cn=movers,dc=foo,dc=bar';

    /**
     * Entries may be renamed inside this container but never moved out of it.
     */
    public const PINNED_CONTAINER_DN = 'ou=pinned,dc=foo,dc=bar';

    /**
     * Nothing may be moved into this container.
     */
    public const SEALED_CONTAINER_DN = 'ou=sealed,dc=foo,dc=bar';

    /**
     * Holds Delete without administrator rights, plus the subtree delete control beneath one container.
     */
    public const PRUNER_DN = 'cn=pruner,dc=foo,dc=bar';

    public const PRUNER_PASSWORD = '12345';

    /**
     * The only container cn=pruner may delete as a subtree.
     */
    public const PRUNABLE_CONTAINER_DN = 'ou=prunable,dc=foo,dc=bar';

    /**
     * An entry cn=pruner may not delete on its own.
     */
    public const PRUNE_GUARDED_DN = 'cn=guarded,ou=prunable,dc=foo,dc=bar';

    /**
     * Tests assert on replicated state, so they should not wait a production poll for it.
     */
    private const SYNC_POLL_INTERVAL = 0.05;

    /**
     * Serve sync to consumers, which records every write to the journal as a side effect.
     */
    private const JOURNAL_SYNC = 'sync';

    /**
     * Record every write for auditing, without serving sync.
     */
    private const JOURNAL_AUDIT = 'audit';

    /**
     * The value when --journal is absent; passing it without one means {@see self::JOURNAL_SYNC}.
     */
    private const JOURNAL_OFF = 'off';

    /**
     * The fixed directory content every suite using this harness starts from.
     */
    private const SEED_LDIF = __DIR__ . '/../resources/seed/backend-storage-seed.ldif';

    protected function configure(): void
    {
        $this
            ->setName('ldap-backend-storage')
            ->setDescription('Run the test LDAP server with a pluggable storage backend')
            ->addOption(
                'transport',
                null,
                InputOption::VALUE_REQUIRED,
                'Transport type (tcp, unix)',
                'tcp',
            )
            ->addOption(
                'storage',
                null,
                InputOption::VALUE_REQUIRED,
                'Storage adapter (memory, sqlite, mysql)',
                'sqlite',
            )
            ->addOption(
                'runner',
                null,
                InputOption::VALUE_REQUIRED,
                'Server runner (pcntl, swoole)',
                'pcntl',
            )
            ->addOption(
                'swoole-workers',
                null,
                InputOption::VALUE_REQUIRED,
                'Swoole worker processes: 1 for a single process, 0 to auto-detect the CPU count',
                '1',
            )
            ->addOption(
                'port',
                null,
                InputOption::VALUE_REQUIRED,
                'Port to listen on',
                (string) TestWorker::port(),
            )
            ->addOption(
                'seed-entries',
                null,
                InputOption::VALUE_REQUIRED,
                'Number of additional seed entries to generate',
                '0',
            )
            ->addOption(
                'seed-attributes',
                null,
                InputOption::VALUE_REQUIRED,
                'Filler attributes added to each seed entry to widen the return path (0 = none)',
                '0',
            )
            ->addOption(
                'seed-profile',
                null,
                InputOption::VALUE_REQUIRED,
                sprintf(
                    'Shape of the generated seed entries (%s)',
                    self::enumChoices(SeedProfile::cases()),
                ),
                SeedProfile::Minimal->value,
            )
            ->addOption(
                'seed-groups',
                null,
                InputOption::VALUE_REQUIRED,
                'Number of groups to generate for the group ops (0 = none)',
                '0',
            )
            ->addOption(
                'seed-group-size',
                null,
                InputOption::VALUE_REQUIRED,
                'Members seeded into each generated group',
                '0',
            )
            ->addOption(
                'validation-mode',
                null,
                InputOption::VALUE_REQUIRED,
                'Schema validation mode (strict, lenient, off)',
                'strict',
            )
            ->addOption(
                'schema-ldif',
                null,
                InputOption::VALUE_REQUIRED,
                'Path to a subschema LDIF file whose definitions are merged into the schema',
                '',
            )
            ->addOption(
                'max-attribute-values',
                null,
                InputOption::VALUE_REQUIRED,
                'How many values an attribute may hold when its type declares no cap of its own',
                (string) SchemaConfig::DEFAULT_MAX_ATTRIBUTE_VALUES,
            )
            ->addOption(
                'max-password-values',
                null,
                InputOption::VALUE_REQUIRED,
                'How many userPassword values the password configuration lets an entry hold',
                '1',
            )
            ->addOption(
                'hash-scheme',
                null,
                InputOption::VALUE_REQUIRED,
                'The scheme new passwords are hashed with instead of the default: argon2, bcrypt or ssha',
            )
            ->addOption(
                'allow-relax',
                null,
                InputOption::VALUE_NONE,
                'Grant the Relax Rules control to authenticated identities',
            )
            ->addOption(
                'allow-proxy',
                null,
                InputOption::VALUE_NONE,
                'Grant cn=user the Proxied Authorization control for identities under ou=people',
            )
            ->addOption(
                'open-monitor',
                null,
                InputOption::VALUE_NONE,
                'Loosen cn=monitor from the administrators-only default to any authenticated identity',
            )
            ->addOption(
                'hide-rootdse-vendor',
                null,
                InputOption::VALUE_NONE,
                'Deny reads of the Root DSE vendorName attribute, to exercise per-attribute policy on it',
            )
            ->addOption(
                'admin-only-subschema',
                null,
                InputOption::VALUE_NONE,
                'Tighten cn=Subschema from the authenticated default to the administrators group',
            )
            ->addOption(
                'manager',
                null,
                InputOption::VALUE_NONE,
                'Configure a break-glass manager identity (cn=manager) so tests can read userPassword back',
            )
            ->addOption(
                'monitor',
                null,
                InputOption::VALUE_NONE,
                'Enable the cn=monitor entry',
            )
            ->addOption(
                'log',
                null,
                InputOption::VALUE_NONE,
                'Write server log messages to stdout for a test to wait on instead of sleeping',
            )
            ->addOption(
                'mysql-dsn',
                null,
                InputOption::VALUE_REQUIRED,
                'The MySQL DSN to store in instead of the one MYSQL_DSN names, for a test with a database of its own',
                '',
            )
            ->addOption(
                'memory-limit',
                null,
                InputOption::VALUE_REQUIRED,
                'The PHP memory_limit the server runs under, holding it to a known budget whatever php.ini sets',
                '',
            )
            ->addOption(
                'journal',
                null,
                InputOption::VALUE_OPTIONAL,
                sprintf(
                    'Record writes to the change journal: "%s" also serves them to consumers, "%s" only logs them',
                    self::JOURNAL_SYNC,
                    self::JOURNAL_AUDIT,
                ),
                self::JOURNAL_OFF,
            )
            ->addOption(
                'max-search-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'Maximum entries examined per search before adminLimitExceeded (0 = no limit)',
                '0',
            )
            ->addOption(
                'max-search-vlv-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'Maximum entries examined per VLV search (0 = the regular lookthrough)',
                '0',
            )
            ->addOption(
                'max-search-size',
                null,
                InputOption::VALUE_REQUIRED,
                'Maximum entries returned per search (0 = no limit)',
                '0',
            )
            ->addOption(
                'max-paging-sessions',
                null,
                InputOption::VALUE_REQUIRED,
                'Maximum concurrent paging sessions before the oldest is aged out',
                '25',
            )
            ->addOption(
                'seed-ldif',
                null,
                InputOption::VALUE_REQUIRED,
                'Path to the LDIF seeded at startup',
                self::SEED_LDIF,
            )
            ->addOption(
                'no-seed-validation',
                null,
                InputOption::VALUE_NONE,
                'Seed without schema validation, for fixtures the configured schema deliberately does not cover',
            )
            ->addOption(
                'keep-storage',
                null,
                InputOption::VALUE_NONE,
                'Keep what sqlite or mysql storage already holds and seed only the entries it is missing',
            )
            ->addOption(
                'substring-index',
                null,
                InputOption::VALUE_REQUIRED,
                'Substring index for sqlite or mysql storage: auto, trigram or none',
                'auto',
            )
            ->addOption(
                'sqlite-heap-limit',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes of native memory SQLite may hold in each server process; no limit when omitted',
                '',
            )
            ->addOption(
                'sqlite-temp-store',
                null,
                InputOption::VALUE_REQUIRED,
                'Where SQLite keeps temporary tables and indices: default, or file to opt out of memory',
                'default',
            );
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $io = new SymfonyStyle($input, $output);
        $memoryLimit = $this->getStringOption(
            $input,
            'memory-limit',
        );

        if ($memoryLimit !== '') {
            ini_set(
                'memory_limit',
                $memoryLimit,
            );
        }

        $transport = $this->getStringOption($input, 'transport');
        $storage = $this->getStringOption($input, 'storage');
        $runner = $this->getStringOption($input, 'runner');
        $port = (int) $this->getStringOption($input, 'port');
        $seedEntries = (int) $this->getStringOption($input, 'seed-entries');
        $seedAttributes = (int) $this->getStringOption($input, 'seed-attributes');
        $seedGroups = (int) $this->getStringOption($input, 'seed-groups');
        $seedGroupSize = (int) $this->getStringOption($input, 'seed-group-size');
        $keepStorage = (bool) $input->getOption('keep-storage');

        if (!in_array($storage, ['memory', 'sqlite', 'mysql'], true)) {
            $io->error("Invalid --storage value: {$storage}. Expected one of: memory, sqlite, mysql.");

            return Command::FAILURE;
        }

        if (!in_array($runner, ['pcntl', 'swoole'], true)) {
            $io->error("Invalid --runner value: {$runner}. Expected one of: pcntl, swoole.");

            return Command::FAILURE;
        }

        if ($seedEntries < 0) {
            $io->error("Invalid --seed-entries value: {$seedEntries}. Must be zero or greater.");

            return Command::FAILURE;
        }

        if ($seedGroups < 0 || $seedGroupSize < 0) {
            $io->error('Invalid --seed-groups or --seed-group-size value. Must be zero or greater.');

            return Command::FAILURE;
        }

        if ($seedGroupSize > $seedEntries) {
            $io->error("Invalid --seed-group-size value: {$seedGroupSize}. Cannot exceed --seed-entries ({$seedEntries}).");

            return Command::FAILURE;
        }

        if ($seedAttributes < 0) {
            $io->error("Invalid --seed-attributes value: {$seedAttributes}. Must be zero or greater.");

            return Command::FAILURE;
        }

        $seedProfileValue = $this->getStringOption(
            $input,
            'seed-profile',
        );
        $seedProfile = SeedProfile::tryFrom($seedProfileValue);

        if ($seedProfile === null) {
            $io->error(sprintf(
                'Invalid --seed-profile value: %s. Expected one of: %s.',
                $seedProfileValue,
                self::enumChoices(SeedProfile::cases()),
            ));

            return Command::FAILURE;
        }
        $generator = $seedProfile->generator($seedAttributes);

        $validationMode = match ($this->getStringOption($input, 'validation-mode')) {
            'strict' => SchemaValidationMode::Strict,
            'lenient' => SchemaValidationMode::Lenient,
            'off' => SchemaValidationMode::Off,
            default => null,
        };

        if ($validationMode === null) {
            $io->error('Invalid --validation-mode value. Expected one of: strict, lenient, off.');

            return Command::FAILURE;
        }

        $network = (new NetworkConfig())
            ->setPort($port)
            ->setTransport($transport)
            ->setSocketAcceptTimeout(0.1);

        $storageConfig = $this->createStorageConfig(
            $storage,
            $keepStorage,
            $this->getStringOption(
                $input,
                'mysql-dsn',
            ),
        );
        $this->tunePdoStorage(
            $storageConfig,
            $input,
        );

        $serverOptions = (new ServerOptions(
            new DatabaseConfig(
                $storageConfig,
                [self::ROOT_DN],
            ),
            networkConfig: $network,
            schemaConfig: $this->buildSchemaConfig(
                $validationMode,
                $this->getStringOption($input, 'schema-ldif'),
                (int) $this->getStringOption($input, 'max-attribute-values'),
            ),
            passwordConfig: new PasswordConfig(
                maxPasswordValues: max(
                    1,
                    (int) $this->getStringOption($input, 'max-password-values'),
                ),
                storage: $this->hashingFor($input->getOption('hash-scheme')),
            ),
            searchLimitsConfig: new SearchLimitsConfig(
                maxSearchSize: $this->getCountOption(
                    $input,
                    'max-search-size',
                ),
                maxSearchLookthrough: $this->getCountOption(
                    $input,
                    'max-search-lookthrough',
                ),
                maxSearchVlvLookthrough: $this->getCountOption(
                    $input,
                    'max-search-vlv-lookthrough',
                ),
                maxPagingSessions: $this->getCountOption(
                    $input,
                    'max-paging-sessions',
                ),
            ),
        ))
            ->setAdministrators(Subject::group('cn=admins,dc=foo,dc=bar'))
            ->setMonitorEnabled((bool) $input->getOption('monitor'))
            ->setLogger($input->getOption('log') === true ? new StdoutLogger() : null)
            ->setOnServerReady(fn() => fwrite(STDOUT, 'server starting...' . PHP_EOL));

        $this->applyJournalMode($serverOptions, $input);

        if ($input->getOption('allow-relax')) {
            $serverOptions->setAclRules(
                $serverOptions->getAclRules()->appendControlRules(
                    ControlRule::allow(
                        Subject::authenticated(),
                        Target::any(),
                        Control::OID_RELAX_RULES,
                    ),
                ),
            );
        }

        if ($input->getOption('allow-proxy')) {
            $serverOptions->setAclRules(
                $serverOptions->getAclRules()->appendControlRules(
                    ControlRule::allow(
                        Subject::dn('cn=user,dc=foo,dc=bar'),
                        Target::subtree('ou=people,dc=foo,dc=bar'),
                        Control::OID_PROXY_AUTHORIZATION,
                    ),
                ),
            );
        }

        if ($input->getOption('admin-only-subschema')) {
            $serverOptions->setAclRules(
                $serverOptions->getAclRules()->withSubschemaAccess(
                    Subject::group('cn=admins,dc=foo,dc=bar'),
                ),
            );
        }

        if ($input->getOption('open-monitor')) {
            $serverOptions->setAclRules(
                $serverOptions->getAclRules()->withMonitorAccess(Subject::authenticated()),
            );
        }

        if ($input->getOption('hide-rootdse-vendor')) {
            // Prepended rather than appended, since a deny only takes effect if it is matched first.
            $rules = $serverOptions->getAclRules();
            $serverOptions->setAclRules(
                $rules->replaceAttributeRules(
                    AttributeRule::deny(
                        Subject::anyone(),
                        Target::dn(''),
                        'vendorName',
                    )->forRead(),
                    ...$rules->attributes,
                ),
            );
        }

        $this->grantSubtreeMoves($serverOptions);
        $this->grantSubtreeDeletes($serverOptions);

        if ($input->getOption('manager')) {
            $serverOptions->setManager(new ManagerIdentity(
                new Dn(self::MANAGER_DN),
                '{SHA}' . base64_encode(sha1(self::MANAGER_PASSWORD, true)),
            ));
        }

        $serverOptions
            ->setRunnerConfig(new RunnerConfig(
                $runner === 'swoole' ? RunnerMode::Swoole : RunnerMode::Pcntl,
                (int) $this->getStringOption($input, 'swoole-workers'),
            ));

        $container = Container::forServer($serverOptions);
        $server = new LdapServer(
            $serverOptions,
            $container,
        );

        $seedLdif = $this->getStringOption($input, 'seed-ldif');
        $validateSeed = !$input->getOption('no-seed-validation');

        $seed = function () use (
            $server,
            $seedLdif,
            $validateSeed,
            $generator,
            $seedEntries,
            $seedGroups,
            $seedGroupSize,
            $keepStorage,
        ): void {
            $server->seed(
                new FileLdifLoader($seedLdif),
                new SeedOptions(
                    ignoreValidation: !$validateSeed,
                    skipExisting: $keepStorage,
                ),
            );

            // Only a profile built to satisfy the schema is validated; the others exist to widen the return path.
            $server->seedEntries(
                $this->generatedEntries(
                    $generator,
                    $seedEntries,
                    $seedGroups,
                    $seedGroupSize,
                ),
                new SeedOptions(
                    ignoreValidation: !$generator->isSchemaValid(),
                    skipExisting: $keepStorage,
                ),
            );
        };

        if ($runner === 'swoole') {
            \Swoole\Coroutine\run($seed);
        } else {
            $seed();
        }

        $server->run();

        return Command::SUCCESS;
    }

    /**
     * The generated people and the load groups, built as they are seeded so none are held for the server's lifetime.
     *
     * @return Generator<Entry>
     */
    private function generatedEntries(
        SeedEntryGeneratorInterface $generator,
        int $count,
        int $groups,
        int $groupSize,
    ): Generator {
        yield from $generator->generate($count);
        yield from $this->loadGroups(
            $groups,
            $groupSize,
        );
    }

    /**
     * Groups the group ops work against, each holding the first $size generated people.
     *
     * @return list<Entry>
     */
    private function loadGroups(
        int $count,
        int $size,
    ): array {
        $members = [];
        $groups = [];
        $seedDn = new SeedDn();

        for ($i = 1; $i <= $size; $i++) {
            $members[] = $seedDn->person($i);
        }

        for ($g = 0; $g < $count; $g++) {
            $group = new Entry(
                new Dn('cn=load-group-' . $g . ',' . SeedDn::PEOPLE),
                new Attribute(
                    'cn',
                    "load-group-{$g}",
                ),
                new Attribute(
                    'objectClass',
                    'groupOfNames',
                ),
            );

            if ($members !== []) {
                $group->add(
                    'member',
                    ...$members,
                );
            }
            $groups[] = $group;
        }

        return $groups;
    }

    /**
     * Clears whatever a previous run left behind unless the storage is kept.
     */
    private function createStorageConfig(
        string $storage,
        bool $keepStorage,
        string $mysqlDsn,
    ): StorageConfigInterface {
        if ($storage === 'memory') {
            return new InMemoryStorageConfig();
        }
        if ($storage === 'sqlite') {
            return $this->createSqliteConfig($keepStorage);
        }

        return $this->createMysqlConfig(
            $keepStorage,
            $mysqlDsn,
        );
    }

    /**
     * Applies the substring index and SQLite memory options a load test varies between runs.
     *
     * @throws InvalidArgumentException when an option names a value the storage cannot take
     */
    private function tunePdoStorage(
        StorageConfigInterface $config,
        InputInterface $input,
    ): void {
        if (!$config instanceof PdoConfig) {
            return;
        }

        $config->setSubstringIndexMode(match ($this->getStringOption($input, 'substring-index')) {
            'auto' => SubstringIndexMode::Auto,
            'trigram' => SubstringIndexMode::Trigram,
            'none' => SubstringIndexMode::None,
            default => throw new InvalidArgumentException('--substring-index must be one of: auto, trigram, none.'),
        });
        $this->applySqliteHeapLimit(
            $config,
            $input,
        );
        $this->applySqliteTempStore(
            $config,
            $input,
        );
    }

    /**
     * @throws InvalidArgumentException when the option is neither default nor file, or the storage is not SQLite
     */
    private function applySqliteTempStore(
        PdoConfig $config,
        InputInterface $input,
    ): void {
        $tempStore = $this->getStringOption($input, 'sqlite-temp-store');
        if ($tempStore === 'default') {
            return;
        }
        if ($tempStore !== 'file' || $config->getDriver() !== PdoDriver::Sqlite) {
            throw new InvalidArgumentException('--sqlite-temp-store must be default or file, and needs sqlite storage.');
        }

        // A later pragma wins, so this overrides the default that keeps temporary storage in memory.
        $config->setSessionStatements([
            ...$config->getSessionStatements(),
            'PRAGMA temp_store = FILE',
        ]);
    }

    /**
     * @throws InvalidArgumentException when the limit is not a positive number of bytes
     */
    private function applySqliteHeapLimit(
        PdoConfig $config,
        InputInterface $input,
    ): void {
        $heapLimit = $this->getStringOption($input, 'sqlite-heap-limit');
        if ($heapLimit === '') {
            return;
        }

        $bytes = (int) $heapLimit;
        if ($bytes < 1) {
            throw new InvalidArgumentException('--sqlite-heap-limit must be a positive number of bytes.');
        }
        $config->setSqliteHeapLimit($bytes);
    }

    private function createSqliteConfig(bool $keepStorage): PdoConfig
    {
        $dbPath = TestWorker::path('backend_storage.sqlite');

        if (!$keepStorage) {
            $this->removeSqliteFiles($dbPath);
        }

        return PdoConfig::forSqlite($dbPath);
    }

    private function createMysqlConfig(
        bool $keepStorage,
        string $mysqlDsn,
    ): PdoConfig {
        $dsn = $mysqlDsn !== ''
            ? $mysqlDsn
            : (getenv('MYSQL_DSN') ?: 'mysql:host=127.0.0.1;port=3306;dbname=freedsx');
        $user = getenv('MYSQL_USER') ?: 'root';
        $password = getenv('MYSQL_PASSWORD') ?: 'root';

        if (!$keepStorage) {
            $this->dropMysqlTables(
                $dsn,
                $user,
                $password,
            );
        }

        return PdoConfig::forMysql(
            $dsn,
            $user,
            $password,
        );
    }

    private function removeSqliteFiles(string $dbPath): void
    {
        foreach ([$dbPath, $dbPath . '-wal', $dbPath . '-shm'] as $path) {
            if (file_exists($path)) {
                unlink($path);
            }
        }
    }

    private function dropMysqlTables(
        string $dsn,
        string $user,
        string $password,
    ): void {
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
    }

    /**
     * Lets cn=mover rename entries without administrator rights, while pinning one container shut.
     */
    private function grantSubtreeMoves(ServerOptions $serverOptions): void
    {
        $mover = Subject::dn(self::MOVER_DN);

        $serverOptions->setAclRules(
            $serverOptions->getAclRules()
                ->appendOperationRules(
                    OperationRule::allow(
                        $mover,
                        Target::subtree(self::ROOT_DN),
                        OperationType::ModifyDn,
                    ),
                )
                ->appendAttributeRules(
                    AttributeRule::allow(
                        $mover,
                        Target::subtree(self::ROOT_DN),
                        'cn',
                        'ou',
                    )->forWrite(),
                )
                // Denies first, since the first match wins.
                ->appendRelocationRules(
                    RelocationRule::deny(
                        $mover,
                        Target::subtree(self::PINNED_CONTAINER_DN),
                        RelocationAccess::Out,
                    ),
                    RelocationRule::deny(
                        $mover,
                        Target::subtree(self::SEALED_CONTAINER_DN),
                        RelocationAccess::In,
                    ),
                    RelocationRule::allow(
                        Subject::group(self::MOVERS_GROUP_DN),
                        Target::subtree(self::ROOT_DN),
                    ),
                ),
        );
    }

    /**
     * Lets cn=pruner delete anywhere, but delete a subtree only beneath the prunable container.
     */
    private function grantSubtreeDeletes(ServerOptions $serverOptions): void
    {
        $pruner = Subject::dn(self::PRUNER_DN);

        $serverOptions->setAclRules(
            $serverOptions->getAclRules()
                // Denies first, since the first match wins.
                ->appendOperationRules(
                    OperationRule::deny(
                        $pruner,
                        Target::dn(self::PRUNE_GUARDED_DN),
                        OperationType::Delete,
                    ),
                    OperationRule::allow(
                        $pruner,
                        Target::subtree(self::ROOT_DN),
                        OperationType::Delete,
                    ),
                )
                ->appendControlRules(
                    ControlRule::allow(
                        $pruner,
                        Target::subtree(self::PRUNABLE_CONTAINER_DN),
                        Control::OID_SUBTREE_DELETE,
                    ),
                ),
        );
    }

    /**
     * Audit mode journals without a replication role, so nothing is served to consumers.
     */
    private function applyJournalMode(
        ServerOptions $serverOptions,
        InputInterface $input,
    ): void {
        // Symfony hands back null when the option is passed without a value.
        $mode = $input->getOption('journal') ?? self::JOURNAL_SYNC;

        match ($mode) {
            self::JOURNAL_SYNC => $serverOptions->setReplicationConfig(ReplicationConfig::forProvider(
                (new ProviderConfig())->setPollInterval(self::SYNC_POLL_INTERVAL),
            )),
            self::JOURNAL_AUDIT => $serverOptions->setChangeJournalConfig(new ChangeJournalConfig(
                auditSink: new JsonLinesAuditSink(AppendOnlyFile::fromPath(TestWorker::path('audit.jsonl'))),
            )),
            self::JOURNAL_OFF => $serverOptions,
            default => throw new RuntimeException(sprintf(
                'Unknown --journal mode "%s".',
                is_string($mode) ? $mode : gettype($mode),
            )),
        };
    }

    /**
     * Null leaves the password configuration on its own default.
     */
    private function hashingFor(mixed $scheme): ?PasswordStorage
    {
        return match ($scheme) {
            null => null,
            'argon2' => PasswordStorage::argon2id(),
            'bcrypt' => PasswordStorage::bcrypt(),
            'ssha' => PasswordStorage::ssha(),
            default => throw new RuntimeException(sprintf(
                'Unknown --hash-scheme "%s".',
                is_string($scheme) ? $scheme : gettype($scheme),
            )),
        };
    }

    private function buildSchemaConfig(
        SchemaValidationMode $validationMode,
        string $schemaLdif,
        int $maxAttributeValues,
    ): SchemaConfig {
        $config = (new SchemaConfig())
            ->setValidationMode($validationMode)
            ->setMaxAttributeValues($maxAttributeValues);

        if ($schemaLdif !== '') {
            $config->addSource(new LdifSchemaSource($schemaLdif));
        }

        return $config;
    }
}
