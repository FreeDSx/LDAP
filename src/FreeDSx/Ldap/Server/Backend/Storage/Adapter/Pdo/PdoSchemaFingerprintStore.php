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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoRowLockDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\LockableTable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use PDO;

/**
 * Keeps the fingerprint of the stored schema as one of the storage settings.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PdoSchemaFingerprintStore implements SchemaFingerprintStoreInterface
{
    private const SETTING = 'schema_fingerprint';

    private const RECORD_SQL = 'REPLACE INTO ldap_storage_settings (name, value) VALUES (?, ?)';

    public function __construct(
        private PdoConnection $connection,
        private PdoRowLockDialectInterface $dialect,
    ) {}

    public function holdSchemaFingerprint(): ?string
    {
        return $this->connection
            ->execute(
                $this->dialect->queryHoldSetting(),
                [self::SETTING],
            )
            ->fetchStringColumn();
    }

    public function lockSchemaFingerprint(): void
    {
        $this->connection->usingPdo(fn(PDO $pdo): array => $this->dialect->lockRowForWrite(
            $pdo,
            LockableTable::StorageSettings,
            [self::SETTING],
        ));
    }

    public function recordSchemaFingerprint(string $fingerprint): void
    {
        $this->connection->execute(
            self::RECORD_SQL,
            [
                self::SETTING,
                $fingerprint,
            ],
        );
    }
}
