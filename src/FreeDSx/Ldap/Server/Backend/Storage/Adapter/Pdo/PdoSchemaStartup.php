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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexChooser;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnsupportedSchemaVersionException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnusableSubstringIndexException;
use PDO;
use PDOException;

/**
 * Readies the database on the first connection: chooses its substring index, then applies and checks the schema.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PdoSchemaStartup
{
    public function __construct(
        private PdoSchema $schema,
        private SubstringIndexChooser $chooser,
        private SubstringIndexSelection $selection,
        private PdoErrorFactory $errors,
        private bool $initializesSchema,
    ) {}

    /**
     * @throws UnusableSubstringIndexException when the database cannot be served by the substring index chosen for it
     * @throws UnsupportedSchemaVersionException when the database was written by a newer schema than this build
     * @throws PDOException when the database refuses a schema statement
     */
    public function prepare(PDO $pdo): void
    {
        $this->schema->assertCompatible($pdo);

        $switching = $this->selection->allowsSwitch();
        $recorded = $this->schema->recordedSubstringIndex($pdo);
        $index = $this->chooser->choose(
            $recorded,
            $recorded === null && $this->holdsEntries($pdo),
            $switching,
        );
        $this->selection->select($index);

        if ($this->initializesSchema) {
            $this->initialize(
                $pdo,
                $index,
                $switching,
            );
        }
    }

    /**
     * A switch leaves the record and the old index's data to the rebuild, which keeps them until it commits.
     */
    private function initialize(
        PDO $pdo,
        SubstringIndexInterface $index,
        bool $switching,
    ): void {
        $retirements = [];

        foreach ($this->chooser->others($index) as $other) {
            $retirements = [
                ...$retirements,
                ...$other->detachStatements(),
                ...($switching ? [] : $other->dropStatements()),
            ];
        }

        $this->schema->apply(
            $pdo,
            $index,
            $retirements,
        );

        if (!$switching) {
            $this->schema->recordSubstringIndex(
                $pdo,
                $index,
            );
        }
    }

    private function holdsEntries(PDO $pdo): bool
    {
        try {
            $statement = $pdo->query('SELECT 1 FROM entries LIMIT 1');
        } catch (PDOException $e) {
            if ($this->errors->of($e)->isMissingTable('entries')) {
                return false;
            }

            throw $e;
        }

        return $statement !== false && $statement->fetchColumn() !== false;
    }
}
