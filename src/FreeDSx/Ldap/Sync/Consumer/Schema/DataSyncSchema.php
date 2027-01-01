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

namespace FreeDSx\Ldap\Sync\Consumer\Schema;

use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\ServedSchemas;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;

/**
 * The schema each connection of a replica's data sync applies entries under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class DataSyncSchema
{
    private ?ResolvedSchema $schema = null;

    private bool $isAwaited = true;

    private bool $isIndexOutdated = true;

    public function __construct(
        private readonly ServedSchemas $schemas,
        private readonly SharedSyncState $shared,
        private readonly DataSyncMarker $marker,
    ) {}

    /**
     * Whether the replica has yet to receive its first complete copy of cn=shared.
     */
    public function isAwaited(): bool
    {
        if ($this->isAwaited) {
            $this->isAwaited = !$this->shared->isComplete();
        }

        return $this->isAwaited;
    }

    /**
     * Chooses the stored schema for the connection about to sync.
     */
    public function adopt(): ResolvedSchema
    {
        $this->schema = $this->schemas->readOrLastUsable();
        $this->isIndexOutdated = $this->marker->schema() !== $this->schema->fingerprint;

        // A refresh that never completes leaves entries indexed under both schemas.
        if ($this->isIndexOutdated) {
            $this->marker->forgetSchema();
        }

        return $this->schema;
    }

    public function current(): ResolvedSchema
    {
        return $this->schema ?? $this->adopt();
    }

    /**
     * Whether entries the provider sends again may still be indexed the way another schema had it.
     */
    public function isIndexOutdated(): bool
    {
        return $this->isIndexOutdated;
    }

    /**
     * Remembers that everything the provider sent is indexed under this schema.
     */
    public function completeRefresh(): void
    {
        if (!$this->isIndexOutdated) {
            return;
        }

        $this->marker->writeSchema($this->current()->fingerprint);
        $this->isIndexOutdated = false;
    }
}
