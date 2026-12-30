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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoSchemaDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\IndexRebuild\IndexRebuildStepsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use PDO;

/**
 * Refills the chosen substring index from scratch during a reindex, recording it and retiring any other.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SubstringIndexRebuild implements IndexRebuildStepsInterface
{
    public function __construct(
        private PdoConnection $connection,
        private PdoSchema $schema,
        private PdoSchemaDialectInterface $dialect,
        private SubstringIndexChooser $chooser,
        private SubstringIndexInterface $index,
        private bool $initializesSchema,
    ) {}

    /**
     * Empties the index first, since re-storing the entries never removes rows of values it no longer indexes.
     */
    public function beforeRestore(): void
    {
        $this->connection->usingPdo(function (PDO $pdo): void {
            $this->index->clear($pdo);

            if ($this->initializesSchema) {
                $this->schema->recordSubstringIndex(
                    $pdo,
                    $this->index,
                );
            }
        });
    }

    /**
     * Drops the other indexes only after the rebuilt one commits, which leaves the recorded one whole when a rebuild fails.
     */
    public function afterCommit(): void
    {
        if (!$this->initializesSchema) {
            return;
        }

        $statements = [];

        foreach ($this->chooser->others($this->index) as $other) {
            $statements = [
                ...$statements,
                ...$other->dropStatements(),
            ];
        }

        try {
            $this->connection->usingPdo(fn(PDO $pdo) => $this->dialect->applySchema(
                $pdo,
                $statements,
            ));
        } catch (StorageBusyException) {
            // The rebuild is stored by now, and the next start drops what is still in use here.
        }
    }
}
