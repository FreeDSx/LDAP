<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\ServerOptions;
use PDO;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * The storage backend and its PDO tuning, emptied before the server starts unless asked to keep the last run's.
 */
final class StorageOptionGroup implements StoragePreparingGroupInterface
{
    use ConsoleOptionsTrait;

    private const VALID_STORAGE = ['memory', 'sqlite', 'mysql'];

    /**
     * Each table is dropped before the tables it references, which the foreign keys require.
     */
    private const MYSQL_TABLES = [
        'ldap_replica_pwpolicy_state',
        'entry_attribute_trigrams',
        'entry_attribute_values',
        'entry_attribute_links',
        'entry_link_pending',
        'entry_link_deferred',
        'entries',
        'naming_contexts',
        'ldap_change_journal',
        'ldap_change_journal_seq',
        'ldap_change_journal_floor',
        'ldap_replica_sync_position',
        'ldap_schema_version',
        'ldap_storage_settings',
    ];

    /**
     * SQLite only keeps the last key of each table once a table has asked for it.
     */
    private const LARGE_DIRECTORY = <<<SQL
        CREATE TABLE numbered (id INTEGER PRIMARY KEY AUTOINCREMENT);
        DROP TABLE numbered;
        INSERT INTO sqlite_sequence (name, seq) VALUES ('entries', 5000);
        SQL;

    /**
     * Each command keeps its SQLite database in a file of its own name.
     */
    public function __construct(
        private readonly string $sqliteFile = 'server.sqlite',
        private readonly PdoTuningOptionGroup $tuning = new PdoTuningOptionGroup(),
    ) {}

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'storage',
                null,
                InputOption::VALUE_REQUIRED,
                'Storage adapter (' . self::validStorage() . ')',
                'sqlite',
            )
            ->addOption(
                'mysql-dsn',
                null,
                InputOption::VALUE_REQUIRED,
                'The MySQL DSN to store in instead of the one MYSQL_DSN names, for a test with a database of its own',
                '',
            )
            ->addOption(
                'keep-db',
                null,
                InputOption::VALUE_NONE,
                'Keep the sqlite or mysql database a previous run left behind instead of starting from an empty one',
            )
            ->addOption(
                'large-directory',
                null,
                InputOption::VALUE_NONE,
                'Number the entries of an empty sqlite database from where the server takes a directory for a large one',
            );
        $this->tuning->define($command);
    }

    /**
     * Whether the last run's data is kept, which each loader decides how to seed around.
     */
    public static function keepsDatabase(InputInterface $input): bool
    {
        return $input->hasOption('keep-db') && $input->getOption('keep-db') === true;
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $options->getDatabaseConfig()
            ->setStorageConfig($this->storageConfig($input));
    }

    public function prepareStorage(InputInterface $input): void
    {
        if (self::keepsDatabase($input)) {
            return;
        }

        $storageType = $this->storageType($input);

        if ($storageType === 'sqlite') {
            $this->removeSqliteFiles();
            $this->numberEntries($input);

            return;
        }
        if ($storageType !== 'mysql') {
            return;
        }

        $this->dropMysqlTables($this->mysqlConfig($input));
    }

    private function storageConfig(InputInterface $input): StorageConfigInterface
    {
        $storageType = $this->storageType($input);

        if ($storageType === 'memory') {
            return new InMemoryStorageConfig();
        }

        $config = $storageType === 'sqlite'
            ? PdoConfig::forSqlite($this->sqlitePath())
            : $this->mysqlConfig($input);
        $this->tuning->tune(
            $input,
            $config,
        );

        return $config;
    }

    /**
     * @throws InvalidOptionException when the storage is not one the group knows.
     */
    private function storageType(InputInterface $input): string
    {
        $storageType = $this->getStringOption(
            $input,
            'storage',
        );
        if (in_array($storageType, self::VALID_STORAGE, true)) {
            return $storageType;
        }

        throw new InvalidOptionException(
            "Invalid --storage value: {$storageType}. Expected one of: " . self::validStorage() . '.',
        );
    }

    private static function validStorage(): string
    {
        return implode(
            ', ',
            self::VALID_STORAGE,
        );
    }

    private function sqlitePath(): string
    {
        return TestWorker::path($this->sqliteFile);
    }

    private function mysqlConfig(InputInterface $input): PdoConfig
    {
        $dsn = $this->getStringOption(
            $input,
            'mysql-dsn',
        );
        if ($dsn === '') {
            $dsn = getenv('MYSQL_DSN') ?: 'mysql:host=127.0.0.1;port=3306;dbname=freedsx';
        }

        return PdoConfig::forMysql(
            $dsn,
            getenv('MYSQL_USER') ?: 'root',
            getenv('MYSQL_PASSWORD') ?: 'root',
        );
    }

    private function removeSqliteFiles(): void
    {
        $dbPath = $this->sqlitePath();
        foreach ([$dbPath, $dbPath . '-wal', $dbPath . '-shm'] as $path) {
            if (file_exists($path)) {
                unlink($path);
            }
        }
    }

    private function numberEntries(InputInterface $input): void
    {
        if ($input->getOption('large-directory') !== true) {
            return;
        }

        (new PDO('sqlite:' . $this->sqlitePath()))->exec(self::LARGE_DIRECTORY);
    }

    private function dropMysqlTables(PdoConfig $config): void
    {
        $cleanup = new PDO(
            $config->getDsn(),
            $config->getUsername(),
            $config->getPassword(),
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION],
        );
        foreach (self::MYSQL_TABLES as $table) {
            $cleanup->exec("DROP TABLE IF EXISTS {$table}");
        }
    }
}
