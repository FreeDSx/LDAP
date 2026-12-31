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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation\RdnAttributeValues;
use FreeDSx\Ldap\Server\Backend\Write\OperationalAttributeGenerator;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolationGate;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\StoredSettingsGuard;

/**
 * Creates an entry.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AddEntryHandler
{
    use AppliesSystemChanges;

    public function __construct(
        private TransactionalEntryWrite $writes,
        private EntryPlacementGuard $placement,
        private SchemaViolationGate $schemaGate,
        private OperationalAttributeGenerator $operationalAttrs,
        private RdnAttributeValues $rdnValues,
        private StoredPassword $password,
        private StoredSettingsGuard $settings,
    ) {}

    /**
     * @throws OperationException
     */
    public function handle(
        AddCommand $command,
        WriteContext $context,
    ): void {
        $this->writes->add(
            $context,
            fn(): Entry => $this->prepared(
                $command,
                $context,
            ),
        );
    }

    /**
     * @throws OperationException
     */
    private function prepared(
        AddCommand $command,
        WriteContext $context,
    ): Entry {
        $this->settings->lockToAdd($command->entry->getDn());
        // Answered ahead of the schema: a schema error is no answer for an entry the server could never hold.
        $this->placement->assertAddContext($command->entry->getDn());
        // Worked on a copy, so a retried attempt never sees what an earlier one merged or stamped.
        $entry = $command->entry->makeCopy();
        // Merged before validation, so the values naming the entry count toward what its object classes require.
        $this->rdnValues->merge($entry);

        $bulkLoad = $context->bulkLoadOptions();

        $this->password->prepareForStorage(
            $entry,
            [],
            $context,
        );
        // Before the insert, whose entryUUID key would otherwise tell a client barred from supplying one which are held.
        $this->schemaGate->assertAddAllowed(
            $entry,
            $context,
        );
        $this->placement->assertAddPlacement(
            $entry,
            $entry->getDn()->normalize(),
            $context->isSystem(),
        );
        $this->settings->assertMayAdd(
            $entry,
            $context,
        );

        // A bulk load keeps the operational attributes its source supplied.
        if ($bulkLoad !== null) {
            $this->operationalAttrs->applyForBulkLoad(
                $entry,
                $bulkLoad->actorDn->toString(),
            );
        } else {
            $this->operationalAttrs->applyForAdd(
                $entry,
                $context,
            );
        }

        $this->applySystemChanges(
            $entry,
            $command->systemChanges,
        );
        $context->controlEvaluator()?->evaluateAddition($entry);

        return $entry;
    }
}
