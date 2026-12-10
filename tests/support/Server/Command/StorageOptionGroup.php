<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\ServerOptions;
use InvalidArgumentException;
use PDO;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * The storage backend, starting from an empty database unless asked to keep the last run's, and its change journal.
 */
final class StorageOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    private const VALID_STORAGE = ['memory', 'sqlite', 'mysql'];

    private const MYSQL_TABLES = [
        'ldap_replica_pwpolicy_state',
        'entry_attribute_trigrams',
        'entry_attribute_values',
        'entry_attribute_links',
        'entry_link_pending',
        'entry_link_deferred',
        'entries',
        'ldap_change_journal',
        'ldap_change_journal_seq',
        'ldap_schema_version',
    ];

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
                'sqlite-heap-limit',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes of native memory SQLite may hold in the server process; no limit when omitted',
                '',
            )
            ->addOption(
                'keep-db',
                null,
                InputOption::VALUE_NONE,
                'Serve the sqlite database a previous run left behind, without seeding it',
            )
            ->addOption(
                'journal-retention',
                null,
                InputOption::VALUE_REQUIRED,
                'Keep at most this many change-journal records, which runs the periodic retention sweep',
                '',
            );
    }

    public static function keepsDatabase(InputInterface $input): bool
    {
        return $input->getOption('keep-db') === true;
    }

    /**
     * A SQLite database at the path, emptied first unless the last run's is kept.
     */
    public static function sqliteAt(
        string $dbPath,
        bool $keepExisting,
    ): PdoConfig {
        if (!$keepExisting) {
            self::removeSqliteFiles($dbPath);
        }

        return PdoConfig::forSqlite($dbPath);
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $options->getDatabaseConfig()
            ->setStorageConfig($this->storageConfig($input));

        $this->applyIntWhenGiven(
            $input,
            'journal-retention',
            static fn(int $maxRecords) => $options->setChangeJournalConfig(new ChangeJournalConfig(
                new RetentionPolicy(maxRecords: $maxRecords),
            )),
        );
    }

    private function storageConfig(InputInterface $input): StorageConfigInterface
    {
        $storageType = $this->getStringOption(
            $input,
            'storage',
        );

        return match ($storageType) {
            'sqlite' => $this->sqliteConfig($input),
            'mysql' => $this->mysqlConfig(),
            'memory' => new InMemoryStorageConfig(),
            default => throw new InvalidOptionException(
                "Invalid --storage value: {$storageType}. Expected one of: " . self::validStorage() . '.',
            ),
        };
    }

    private static function validStorage(): string
    {
        return implode(
            ', ',
            self::VALID_STORAGE,
        );
    }

    private function sqliteConfig(InputInterface $input): PdoConfig
    {
        $config = self::sqliteAt(
            TestWorker::path('server.sqlite'),
            self::keepsDatabase($input),
        );
        $heapLimit = $this->getStringOption(
            $input,
            'sqlite-heap-limit',
        );
        if ($heapLimit === '') {
            return $config;
        }

        $bytes = (int) $heapLimit;
        if ($bytes < 1) {
            throw new InvalidArgumentException('--sqlite-heap-limit must be a positive number of bytes.');
        }

        return $config->setSqliteHeapLimit($bytes);
    }

    private static function removeSqliteFiles(string $dbPath): void
    {
        foreach ([$dbPath, $dbPath . '-wal', $dbPath . '-shm'] as $path) {
            if (file_exists($path)) {
                unlink($path);
            }
        }
    }

    private function mysqlConfig(): PdoConfig
    {
        $dsn = getenv('MYSQL_DSN') ?: 'mysql:host=127.0.0.1;port=3306;dbname=freedsx';
        $user = getenv('MYSQL_USER') ?: 'root';
        $password = getenv('MYSQL_PASSWORD') ?: 'root';

        $cleanup = new PDO(
            $dsn,
            $user,
            $password,
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION],
        );
        foreach (self::MYSQL_TABLES as $table) {
            $cleanup->exec("DROP TABLE IF EXISTS {$table}");
        }
        unset($cleanup);

        return PdoConfig::forMysql(
            $dsn,
            $user,
            $password,
        );
    }
}
