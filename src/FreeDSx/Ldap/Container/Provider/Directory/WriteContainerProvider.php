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

namespace FreeDSx\Ldap\Container\Provider\Directory;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\Provider\ContainerProviderInterface;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Schema\Validation\SchemaValidator;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageServices;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation\RdnAttributeValues;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation\WriteEntryOperationHandler;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\SubtreeEnumerator;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\SubtreeMoveRecorder;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\ComputeUpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\DeleteCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\DeleteSubtreeCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\AddedLinkGuard;
use FreeDSx\Ldap\Server\Backend\Write\Operation\AddEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\ComputeUpdateHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\DeleteEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\DeleteSubtreeHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\EntryMutation;
use FreeDSx\Ldap\Server\Backend\Write\Operation\EntryPlacementGuard;
use FreeDSx\Ldap\Server\Backend\Write\Operation\Linked\LinkedChangeReplay;
use FreeDSx\Ldap\Server\Backend\Write\Operation\Linked\LinkedChanges;
use FreeDSx\Ldap\Server\Backend\Write\Operation\LinkTargetVisibility;
use FreeDSx\Ldap\Server\Backend\Write\Operation\LockedEntryAccess;
use FreeDSx\Ldap\Server\Backend\Write\Operation\MoveEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\PasswordDeleteResolver;
use FreeDSx\Ldap\Server\Backend\Write\Operation\PasswordStorageEncoder;
use FreeDSx\Ldap\Server\Backend\Write\Operation\ReferenceGuard;
use FreeDSx\Ldap\Server\Backend\Write\Operation\StoredPassword;
use FreeDSx\Ldap\Server\Backend\Write\Operation\StoredPasswordGuard;
use FreeDSx\Ldap\Server\Backend\Write\Operation\SubtreeDelete\SubtreeChunkRemover;
use FreeDSx\Ldap\Server\Backend\Write\Operation\TransactionalEntryWrite;
use FreeDSx\Ldap\Server\Backend\Write\Operation\UpdateEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\OperationalAttributeGenerator;
use FreeDSx\Ldap\Server\Backend\Write\Routing\ReservedContextWriteGuard;
use FreeDSx\Ldap\Server\Backend\Write\Routing\WriteCommandFactory;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaGuard;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaTransaction;
use FreeDSx\Ldap\Server\Backend\Write\Schema\EntrySizeLimit;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolationGate;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\Backend\Write\WriterStanding;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\ServerOwnedEntryRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\SharedEntryRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\StoredSettingsGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\ThrottledReloadRequester;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Subentry\SubentryPlacementGuard;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\ServerOptions;

/**
 * Registers the handler of each kind of write and the checks it runs.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class WriteContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            OperationalAttributeGenerator::class => $this->makeOperationalAttributeGenerator(...),
            ReservedContextWriteGuard::class => static fn(Container $c): ReservedContextWriteGuard
                => new ReservedContextWriteGuard(
                    $c->get(NamingContextRegistry::class),
                    $c->get(SeededEntries::class),
                    $c->get(SharedEntryRules::class),
                ),
            WriteCommandFactory::class => static fn(Container $c): WriteCommandFactory => new WriteCommandFactory(
                reservedContexts: $c->get(ReservedContextWriteGuard::class),
            ),
            SubentryPlacementGuard::class => static fn(Container $c): SubentryPlacementGuard => new SubentryPlacementGuard(
                $c->get(ReadEntryInterface::class),
                $c->get(ListEntryInterface::class),
            ),
            EntrySizeLimit::class => static fn(Container $c): EntrySizeLimit => new EntrySizeLimit(
                $c->get(LinkedAttributes::class),
                $c->get(ServedSettings::class)->entryLimits->getMaxEntryBytes(),
            ),
            SchemaViolationGate::class => static fn(Container $c): SchemaViolationGate => new SchemaViolationGate(
                $c->get(SchemaValidator::class),
                $c->get(LinkedAttributes::class),
                $c->get(Schema::class),
                $c->get(EntrySizeLimit::class),
            ),
            RdnAttributeValues::class => static fn(Container $c): RdnAttributeValues => new RdnAttributeValues(
                $c->get(EqualityComparatorResolver::class),
            ),
            WriteEntryOperationHandler::class => static fn(Container $c): WriteEntryOperationHandler => new WriteEntryOperationHandler(
                $c->get(EqualityComparatorResolver::class),
                $c->get(RdnAttributeValues::class),
            ),
            EntryPlacementGuard::class => static fn(Container $c): EntryPlacementGuard => new EntryPlacementGuard(
                $c->get(ReadEntryInterface::class),
                $c->get(RowLockableInterface::class),
                $c->get(EntryLocator::class),
                $c->get(SubentryPlacementGuard::class),
                $c->get(AliasResolver::class),
                $c->get(NamingContextRegistry::class),
            ),
            StoredPasswordGuard::class => $this->makeStoredPasswordGuard(...),
            PasswordStorageEncoder::class => static fn(Container $c): PasswordStorageEncoder => new PasswordStorageEncoder(
                $c->get(PasswordStorageServices::class),
                $c->get(PasswordStorageSelector::class),
            ),
            PasswordDeleteResolver::class => static fn(Container $c): PasswordDeleteResolver
                => new PasswordDeleteResolver($c->get(PasswordStorageService::class)),
            StoredPassword::class => static fn(Container $c): StoredPassword => new StoredPassword(
                $c->get(StoredPasswordGuard::class),
                $c->get(PasswordStorageEncoder::class),
                $c->get(PasswordDeleteResolver::class),
                $c->get(CredentialHashFloor::class),
            ),
            EntryMutation::class => static fn(Container $c): EntryMutation => new EntryMutation(
                $c->get(WriteEntryOperationHandler::class),
                $c->get(SchemaViolationGate::class),
                $c->get(OperationalAttributeGenerator::class),
                $c->get(StoredPassword::class),
                $c->get(ServerOwnedEntryRules::class),
                $c->get(EntrySizeLimit::class),
            ),
            CurrentSchemaGuard::class => static fn(Container $c): CurrentSchemaGuard => new CurrentSchemaGuard(
                $c->get(SchemaFingerprintStoreInterface::class),
                $c->get(SchemaFingerprintRecorder::class),
                $c->get(ResolvedSchema::class),
                $c->get(ThrottledReloadRequester::class),
            ),
            CurrentSchemaTransaction::class => static fn(Container $c): CurrentSchemaTransaction
                => new CurrentSchemaTransaction(
                    $c->get(TransactionalWriteInterface::class),
                    $c->get(CurrentSchemaGuard::class),
                ),
            LockedEntryAccess::class => $this->makeLockedEntryAccess(...),
            TransactionalEntryWrite::class => $this->makeTransactionalEntryWrite(...),
            ServerOwnedLinkTargets::class => static fn(Container $c): ServerOwnedLinkTargets
                => new ServerOwnedLinkTargets(
                    $c->get(NamingContextRegistry::class),
                    $c->get(LinkedAttributes::class),
                    $c->get(AttributeTypeSpelling::class),
                ),
            LinkTargetVisibility::class => static fn(Container $c): LinkTargetVisibility => new LinkTargetVisibility(
                $c->get(AccessControlInterface::class),
                $c->get(LinkedAttributes::class),
                $c->get(AttributeTypeSpelling::class),
            ),
            AddedLinkGuard::class => static fn(Container $c): AddedLinkGuard => new AddedLinkGuard(
                $c->get(ServerOwnedLinkTargets::class),
                $c->get(NamingContextRegistry::class),
                $c->get(LinkedAttributes::class),
                $c->get(LinkTargetVisibility::class),
            ),
            AddEntryHandler::class => $this->makeAddEntryHandler(...),
            DeleteEntryHandler::class => $this->makeDeleteEntryHandler(...),
            SubtreeChunkRemover::class => $this->makeSubtreeChunkRemover(...),
            DeleteSubtreeHandler::class => $this->makeDeleteSubtreeHandler(...),
            UpdateEntryHandler::class => $this->makeUpdateEntryHandler(...),
            ComputeUpdateHandler::class => $this->makeComputeUpdateHandler(...),
            MoveEntryHandler::class => $this->makeMoveEntryHandler(...),
            WriteOperationDispatcher::class => static fn(Container $c): WriteOperationDispatcher => new WriteOperationDispatcher([
                AddCommand::class => $c->get(AddEntryHandler::class)->handle(...),
                DeleteCommand::class => $c->get(DeleteEntryHandler::class)->handle(...),
                DeleteSubtreeCommand::class => $c->get(DeleteSubtreeHandler::class)->handle(...),
                UpdateCommand::class => $c->get(UpdateEntryHandler::class)->handle(...),
                ComputeUpdateCommand::class => $c->get(ComputeUpdateHandler::class)->handle(...),
                MoveCommand::class => $c->get(MoveEntryHandler::class)->handle(...),
            ]),
        ];
    }

    /**
     * Superclasses are added in every mode, while structuralObjectClass is stamped only when validation is on.
     */
    private function makeOperationalAttributeGenerator(Container $container): OperationalAttributeGenerator
    {
        return new OperationalAttributeGenerator(
            $container->get(Schema::class),
            $container->get(ServerOptions::class)->getSchemaValidationMode() !== SchemaValidationMode::Off,
        );
    }

    private function makeStoredPasswordGuard(Container $container): StoredPasswordGuard
    {
        $passwords = $container->get(ServedSettings::class)->passwords;

        return new StoredPasswordGuard(
            $container->get(PasswordStorageService::class),
            $passwords->getMaxPasswordValues(),
            $passwords->isAllowPreHashedPasswords(),
            $container->get(WriterStanding::class),
        );
    }

    private function makeLockedEntryAccess(Container $container): LockedEntryAccess
    {
        return new LockedEntryAccess(
            transaction: $container->get(TransactionalWriteInterface::class),
            locks: $container->get(RowLockableInterface::class),
            locator: $container->get(EntryLocator::class),
            reader: $container->get(ReadEntryInterface::class),
            schema: $container->get(CurrentSchemaGuard::class),
        );
    }

    private function makeTransactionalEntryWrite(Container $container): TransactionalEntryWrite
    {
        return new TransactionalEntryWrite(
            writes: $container->get(WriteEntryInterface::class),
            locked: $container->get(LockedEntryAccess::class),
            references: new ReferenceGuard($container->get(ReferenceIntegrityInterface::class)),
            addedLinks: $container->get(AddedLinkGuard::class),
            changeRecorder: $container->get(ChangeRecorderInterface::class),
        );
    }

    private function makeAddEntryHandler(Container $container): AddEntryHandler
    {
        return new AddEntryHandler(
            writes: $container->get(TransactionalEntryWrite::class),
            placement: $container->get(EntryPlacementGuard::class),
            schemaGate: $container->get(SchemaViolationGate::class),
            operationalAttrs: $container->get(OperationalAttributeGenerator::class),
            rdnValues: $container->get(RdnAttributeValues::class),
            password: $container->get(StoredPassword::class),
            settings: $container->get(StoredSettingsGuard::class),
        );
    }

    private function makeDeleteEntryHandler(Container $container): DeleteEntryHandler
    {
        return new DeleteEntryHandler(
            writes: $container->get(TransactionalEntryWrite::class),
            placement: $container->get(EntryPlacementGuard::class),
            settings: $container->get(StoredSettingsGuard::class),
        );
    }

    private function makeDeleteSubtreeHandler(Container $container): DeleteSubtreeHandler
    {
        $options = $container->get(ServerOptions::class);

        return new DeleteSubtreeHandler(
            placement: $container->get(EntryPlacementGuard::class),
            chunks: $container->get(SubtreeChunkRemover::class),
            eventLogger: new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
            sleeper: $container->get(SleeperInterface::class),
        );
    }

    private function makeSubtreeChunkRemover(Container $container): SubtreeChunkRemover
    {
        return new SubtreeChunkRemover(
            locked: $container->get(LockedEntryAccess::class),
            subtree: $container->get(SubtreeEnumerator::class),
            storage: $container->get(WriteEntryInterface::class),
            settings: $container->get(StoredSettingsGuard::class),
            changeRecorder: $container->get(ChangeRecorderInterface::class),
        );
    }

    private function makeUpdateEntryHandler(Container $container): UpdateEntryHandler
    {
        return new UpdateEntryHandler(
            writes: $container->get(TransactionalEntryWrite::class),
            mutation: $container->get(EntryMutation::class),
            placement: $container->get(EntryPlacementGuard::class),
            linkedChanges: $container->get(LinkedChanges::class),
            replay: $container->get(LinkedChangeReplay::class),
        );
    }

    private function makeComputeUpdateHandler(Container $container): ComputeUpdateHandler
    {
        return new ComputeUpdateHandler(
            writes: $container->get(TransactionalEntryWrite::class),
            mutation: $container->get(EntryMutation::class),
            placement: $container->get(EntryPlacementGuard::class),
        );
    }

    private function makeMoveEntryHandler(Container $container): MoveEntryHandler
    {
        return new MoveEntryHandler(
            storage: $container->get(WriteEntryInterface::class),
            locked: $container->get(LockedEntryAccess::class),
            mutation: $container->get(EntryMutation::class),
            placement: $container->get(EntryPlacementGuard::class),
            settings: $container->get(StoredSettingsGuard::class),
            linked: $container->get(LinkedAttributes::class),
            locator: $container->get(EntryLocator::class),
            moveRecorder: new SubtreeMoveRecorder(
                $container->get(ChangeRecorderInterface::class),
                $container->get(SubtreeEnumerator::class),
            ),
        );
    }
}
