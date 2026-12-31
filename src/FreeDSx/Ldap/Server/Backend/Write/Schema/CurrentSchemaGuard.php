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

namespace FreeDSx\Ldap\Server\Backend\Write\Schema;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutdatedSchemaException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprint;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;

/**
 * Refuses a write prepared under a schema other than the stored one, inside the write's transaction.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CurrentSchemaGuard
{
    public function __construct(
        private SchemaFingerprintStoreInterface $fingerprints,
        private SchemaFingerprintRecorder $recorder,
        private ResolvedSchema $schema,
        private ReloadRequesterInterface $reloads,
    ) {}

    /**
     * Runs a write to the entry, which must not have locked or read anything in its transaction yet.
     *
     * @template TResult
     *
     * @param Closure(): TResult $write
     * @param list<Dn> $alsoWritten The entries written along with it.
     * @param bool $isChecked Whether the transaction already checked the schema for every entry it writes.
     *
     * @return TResult
     *
     * @throws OperationException when the write refuses
     * @throws OutdatedSchemaException
     */
    public function write(
        Dn $dn,
        Closure $write,
        array $alsoWritten = [],
        bool $isChecked = false,
    ): mixed {
        // The server's own settings use only shipped definitions, and a schema is repaired among them.
        if (ConfigDn::Root->contains($dn) || ConfigDn::Shared->contains($dn)) {
            return $this->recorder->around(
                [
                    $dn,
                    ...$alsoWritten,
                ],
                $write,
            );
        }

        if (!$isChecked) {
            $this->assertCurrent();
        }

        return $write();
    }

    /**
     * Keeps the stored schema from changing until the transaction ends.
     *
     * @throws OutdatedSchemaException
     */
    public function assertCurrent(): void
    {
        $stored = $this->fingerprints->holdSchemaFingerprint();

        if ($stored === null || $stored === $this->schema->fingerprint || $this->isYetToBeStored($stored)) {
            return;
        }

        // Nothing tells this server when another one on the same database changes the schema.
        $this->reloads->request();

        throw new OutdatedSchemaException();
    }

    private function isYetToBeStored(string $stored): bool
    {
        return !$this->schema->isStored
            && $stored === SchemaFingerprint::of([]);
    }
}
