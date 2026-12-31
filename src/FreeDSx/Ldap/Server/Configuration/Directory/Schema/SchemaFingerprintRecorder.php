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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;

/**
 * Records the fingerprint of the stored schema sets in the transaction that changes them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaFingerprintRecorder
{
    public function __construct(
        private StoredSchemas $stored,
        private SchemaFingerprintStoreInterface $fingerprints,
    ) {}

    /**
     * Runs a change to the entries inside a transaction and records the fingerprint when any of them is a schema set.
     *
     * @template TResult
     *
     * @param list<Dn> $targets
     * @param Closure(): TResult $change
     *
     * @return TResult
     */
    public function around(
        array $targets,
        Closure $change,
    ): mixed {
        return self::nameASet($targets)
            ? $this->recordAfter($change)
            : $change();
    }

    /**
     * Runs a change to the stored sets inside a transaction, one at a time and before any write that reads them.
     *
     * @template TResult
     *
     * @param Closure(): TResult $change
     *
     * @return TResult
     */
    public function recordAfter(Closure $change): mixed
    {
        // Taken before anything is read, or the sets could be read as they were before another change.
        $this->fingerprints->lockSchemaFingerprint();
        $produced = $change();
        $this->fingerprints->recordSchemaFingerprint($this->ofStored());

        return $produced;
    }

    public function isRecorded(): bool
    {
        return $this->fingerprints->holdSchemaFingerprint() === $this->ofStored();
    }

    private function ofStored(): string
    {
        try {
            return SchemaFingerprint::of($this->stored->read());
        } catch (UnreadableEntryException) {
            return SchemaFingerprint::UNREADABLE;
        }
    }

    /**
     * @param list<Dn> $targets
     */
    private static function nameASet(array $targets): bool
    {
        foreach ($targets as $dn) {
            if (SchemaEntry::isSchema($dn)) {
                return true;
            }
        }

        return false;
    }
}
