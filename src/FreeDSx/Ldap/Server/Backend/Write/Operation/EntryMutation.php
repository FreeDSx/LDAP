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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation\WriteEntryOperationHandler;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\ChangeRefusedException;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Write\OperationalAttributeGenerator;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Schema\EntrySizeLimit;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolationGate;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;

/**
 * The entry a command leaves behind: applied, held to the schema and any rules of a server-owned entry, then stamped.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryMutation
{
    public function __construct(
        private WriteEntryOperationHandler $entryHandler,
        private SchemaViolationGate $schemaGate,
        private OperationalAttributeGenerator $operationalAttrs,
        private StoredPassword $password,
        private SeededEntries $seeded,
        private NodeRegistrations $nodes,
        private EntrySizeLimit $entrySize,
    ) {}

    /**
     * @param LinkDelta $links Linked values applied apart from the entry, whose additions are held to the schema with it.
     *
     * @throws OperationException
     */
    public function forUpdate(
        Entry $entry,
        UpdateCommand $command,
        WriteContext $context,
        LinkDelta $links = new LinkDelta(),
    ): Entry {
        $this->password->assertNamesNoPreHashedValue(
            $command,
            $context,
        );
        // Read first, since applying the changes alters the entry in place.
        $passwordsBefore = $this->password->valuesOf($entry);
        $sizeBefore = $this->entrySize->sizeOf($entry);
        $deletes = $this->password->resolveDeletes(
            $command,
            $passwordsBefore,
            $context,
        );
        $resolved = $deletes->command;
        $updated = $this->applyUpdate(
            $entry,
            $deletes,
        );
        $this->password->prepareForStorage(
            $updated,
            $passwordsBefore,
            $context,
        );
        $this->schemaGate->assertModifyAllowed(
            $resolved,
            self::withLinkedAdditions(
                $updated,
                $links,
            ),
            $context,
            $sizeBefore,
        );
        $this->seeded->assertValid($updated);
        $this->nodes->assertValid($updated);
        $this->seeded->markChangedSettings(
            $updated,
            array_values($resolved->changes),
        );
        $this->operationalAttrs->applyForModify(
            $updated,
            $context,
            array_values($resolved->changes),
        );

        return $updated;
    }

    /**
     * @throws OperationException
     */
    public function forMove(
        Entry $entry,
        MoveCommand $command,
        WriteContext $context,
    ): Entry {
        // Refused before the rename applies, whose value checks would otherwise answer a stored value apart from a guess.
        $this->schemaGate->assertCanNameBy($command->newRdn);
        $passwordsBefore = $this->password->valuesOf($entry);
        $sizeBefore = $this->entrySize->sizeOf($entry);
        $moved = $this->entryHandler->apply($entry, $command);
        $this->password->prepareForStorage(
            $moved,
            $passwordsBefore,
            $context,
        );
        $this->schemaGate->assertMoveAllowed(
            $moved,
            $context,
            $sizeBefore,
        );
        $this->operationalAttrs->applyForModify(
            $moved,
            $context,
        );

        return $moved;
    }

    /**
     * @throws OperationException
     */
    private function applyUpdate(
        Entry $entry,
        ResolvedPasswordDeletes $deletes,
    ): Entry {
        try {
            return $this->entryHandler->apply(
                $entry,
                $deletes->command,
            );
        } catch (ChangeRefusedException $e) {
            // A refusal at an earlier change answers the same whatever the guess, leaving nothing to count.
            if (!$deletes->refusedGuessAt($e->changeKey)) {
                throw $e;
            }

            throw new PasswordGuessRefusedException($e);
        }
    }

    private static function withLinkedAdditions(
        Entry $entry,
        LinkDelta $links,
    ): Entry {
        if ($links->isEmpty()) {
            return $entry;
        }
        $copy = $entry->makeCopy();

        foreach ($links->names() as $name) {
            $added = $links->added($name);

            if ($added === []) {
                continue;
            }

            $copy->add(new Attribute(
                $name,
                ...$added,
            ));
        }

        return $copy;
    }
}
