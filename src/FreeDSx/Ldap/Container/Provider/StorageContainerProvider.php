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

namespace FreeDSx\Ldap\Container\Provider;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\OpenedStorage;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\EntryIndexReindexer;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryHeldLinkLookup;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryLinkApplier;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryLinkProjector;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryCandidateNarrower;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryEntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemorySchemaAdoption;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryStoreReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SortKeyComparator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\SerializedEntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\DeferredLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\DnKeyRebuilder;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\PendingLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Link\EntryLinkReach;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextKeyStore;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchemaFingerprintStore;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads\CommittedReadsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads\DirectReads;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionLeaseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionReleasingSleeper;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\NoConnectionLease;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DeferredLinksInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexRebuild;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DnKeyRebuilderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\IndexRebuild\IndexRebuildStepsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\LinkReachInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\NoLinkReach;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NoDeferredLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NoDnKeyRebuilder;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\IndexRebuild\NoIndexRebuildSteps;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NoNamingContextKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ResolvedReferences;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\AnySchemaAdoption;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaAdoptionInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenersInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\UnlockedRows;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Write\Operation\Linked\LinkedChangeReplay;
use FreeDSx\Ldap\Server\Backend\Write\Operation\Linked\LinkedChanges;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaTransaction;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\AuditingChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\SecretRedaction;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorder;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\HeldAdds;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\UnrecordedChanges;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\PdoChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContext;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\StorageListOptionsFactory;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\RuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\StorageRuntimeInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\ServerOptions;
use Psr\Log\NullLogger;

/**
 * Builds the storage adapter selected by the StorageConfigInterface, plus the schema answers every adapter shares.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class StorageContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            AttributeContextInterface::class => $this->makeAttributeContext(...),
            AttributeIndexForms::class => $this->makeAttributeIndexForms(...),
            LinkedAttributes::class => $this->makeLinkedAttributes(...),
            SortKeyComparator::class => $this->makeSortKeyComparator(...),
            StorageListOptionsFactory::class => $this->makeStorageListOptionsFactory(...),
            MemoryLinkApplier::class => $this->makeMemoryLinkApplier(...),
            MemoryLinkProjector::class => $this->makeMemoryLinkProjector(...),
            MemoryCandidateNarrower::class => $this->makeMemoryCandidateNarrower(...),
            MemoryEqualityKeys::class => $this->makeMemoryEqualityKeys(...),
            MemoryEntryLister::class => $this->makeMemoryEntryLister(...),
            InMemoryStorage::class => $this->makeInMemoryStorage(...),
            MemoryStoreReader::class => $this->makeMemoryStoreReader(...),
            ReadEntryInterface::class => $this->makeReads(...),
            ListEntryInterface::class => $this->makeLists(...),
            WriteEntryInterface::class => $this->makeWrites(...),
            TransactionalWriteInterface::class => $this->makeTransaction(...),
            RowLockableInterface::class => $this->makeRowLocks(...),
            SchemaAdoptionInterface::class => $this->makeSchemaAdoption(...),
            SchemaFingerprintStoreInterface::class => fn(Container $container): SchemaFingerprintStoreInterface
                => $this->isPdo($container)
                    ? $container->get(PdoSchemaFingerprintStore::class)
                    : $container->get(InMemoryStorage::class),
            ReferenceIntegrityInterface::class => $this->makeReferenceIntegrity(...),
            LinkedValueLookupInterface::class => $this->makeLinkedValueLookup(...),
            LinkReachInterface::class => fn(Container $container): LinkReachInterface => $this->isPdo($container)
                ? $container->get(EntryLinkReach::class)
                : new NoLinkReach(),
            CommittedReadsInterface::class => fn(Container $container): CommittedReadsInterface => $this->isPdo($container)
                ? $container->get(PdoConnection::class)
                : new DirectReads(),
            ConnectionLeaseInterface::class => fn(Container $container): ConnectionLeaseInterface => $this->isPdo($container)
                ? $container->get(PdoConnection::class)
                : new NoConnectionLease(),
            ConnectionReleasingSleeper::class => static fn(Container $container): ConnectionReleasingSleeper
                => new ConnectionReleasingSleeper(
                    $container->get(SleeperInterface::class),
                    $container->get(ConnectionLeaseInterface::class),
                ),
            DeferredLinksInterface::class => $this->makeDeferredLinks(...),
            LinkedLeafWitness::class => $this->makeLinkedLeafWitness(...),
            LinkedChanges::class => $this->makeLinkedChanges(...),
            LinkedChangeReplay::class => $this->makeLinkedChangeReplay(...),
            DnKeyRebuilderInterface::class => $this->makeDnKeyRebuilder(...),
            NamingContextKeyStoreInterface::class => $this->makeNamingContextKeys(...),
            IndexRebuildStepsInterface::class => $this->makeIndexRebuildSteps(...),
            EntryIndexReindexer::class => $this->makeEntryIndexReindexer(...),
            InMemoryChangeJournal::class => $this->makeInMemoryChangeJournal(...),
            ChangeJournalInterface::class => $this->makeChangeJournal(...),
            ChangeRecorderInterface::class => $this->makeChangeRecorder(...),
            OpenedStorage::class => $this->makeOpenedStorage(...),
        ];
    }

    private function makeOpenedStorage(Container $container): OpenedStorage
    {
        $storage = $this->isPdo($container)
            ? $this->openedPdoStorage($container)
            : $this->openedInMemoryStorage($container);

        return new OpenedStorage([
            ...$storage,
            StorageRuntimeInterface::class => $container->get(StorageRuntimeInterface::class),
            RuntimeInterface::class => $container->get(RuntimeInterface::class),
        ]);
    }

    /**
     * Shares the connection and writer so another container never opens or starts its own.
     *
     * @return array<class-string, object>
     */
    private function openedPdoStorage(Container $container): array
    {
        return [
            PdoConnection::class => $container->get(PdoConnection::class),
            WriterQueueInterface::class => $container->get(WriterQueueInterface::class),
            // The data sync holds parked links in it while a refresh runs.
            PendingLinkWriter::class => $container->get(PendingLinkWriter::class),
            // The substring index is only chosen when the storage first connects.
            SubstringIndexSelection::class => $container->get(SubstringIndexSelection::class),
        ];
    }

    /**
     * The entries live in this instance and would be lost with it.
     *
     * @return array<class-string, object>
     */
    private function openedInMemoryStorage(Container $container): array
    {
        $storage = [InMemoryStorage::class => $container->get(InMemoryStorage::class)];

        // Another container keeps the journal's records and builds its own audit decorator around them.
        return $container->get(ServerOptions::class)->getChangeJournalConfig() === null
            ? $storage
            : $storage + [InMemoryChangeJournal::class => $container->get(InMemoryChangeJournal::class)];
    }

    private function makeReads(Container $container): ReadEntryInterface
    {
        return $this->isPdo($container)
            ? $container->get(EntryReader::class)
            : $container->get(MemoryStoreReader::class);
    }

    private function makeLists(Container $container): ListEntryInterface
    {
        return $this->isPdo($container)
            ? $container->get(EntryLister::class)
            : $container->get(MemoryStoreReader::class);
    }

    /**
     * Reads the store a reload carries under the schema of the configuration being served.
     */
    private function makeMemoryStoreReader(Container $container): MemoryStoreReader
    {
        return new MemoryStoreReader(
            $container->get(InMemoryStorage::class),
            $container->get(LinkedAttributes::class),
            $container->get(MemoryEntryLister::class),
            $container->get(MemoryLinkProjector::class),
        );
    }

    /**
     * Writes reach PDO through the serializing writer, which is what keeps them on a single connection.
     */
    private function makeWrites(Container $container): WriteEntryInterface
    {
        return $this->isPdo($container)
            ? $container->get(SerializedEntryWriter::class)
            : $container->get(InMemoryStorage::class);
    }

    /**
     * The same writer answers this, so a transaction opens on the connection its writes are already routed to.
     */
    private function makeTransaction(Container $container): TransactionalWriteInterface
    {
        return $this->isPdo($container)
            ? $container->get(SerializedEntryWriter::class)
            : $container->get(InMemoryStorage::class);
    }

    /**
     * The per-entry lock a write takes, or a stand-in for storage whose writes never run concurrently.
     */
    private function makeRowLocks(Container $container): RowLockableInterface
    {
        return $this->isPdo($container)
            ? $container->get(SerializedEntryWriter::class)
            : new UnlockedRows($container->get(ReadEntryInterface::class));
    }

    private function makeDnKeyRebuilder(Container $container): DnKeyRebuilderInterface
    {
        return $this->isPdo($container)
            ? $container->get(DnKeyRebuilder::class)
            : new NoDnKeyRebuilder();
    }

    private function makeNamingContextKeys(Container $container): NamingContextKeyStoreInterface
    {
        return $this->isPdo($container)
            ? $container->get(NamingContextKeyStore::class)
            : new NoNamingContextKeys();
    }

    /**
     * In memory storage keeps values as written, so nothing it holds can be left unresolved.
     */
    private function makeReferenceIntegrity(Container $container): ReferenceIntegrityInterface
    {
        return $this->isPdo($container)
            ? $container->get(PendingLinkWriter::class)
            : new ResolvedReferences();
    }

    private function makeLinkedValueLookup(Container $container): LinkedValueLookupInterface
    {
        return $this->isPdo($container)
            ? $container->get(EntryLinks::class)
            : $container->get(MemoryStoreReader::class);
    }

    /**
     * In memory storage keeps values as written and ties none to an entry that may still move.
     */
    private function makeDeferredLinks(Container $container): DeferredLinksInterface
    {
        return $this->isPdo($container)
            ? $container->get(DeferredLinkWriter::class)
            : new NoDeferredLinks();
    }

    private function makeLinkedChanges(Container $container): LinkedChanges
    {
        return new LinkedChanges(
            $container->get(LinkedAttributes::class),
            $container->get(Schema::class),
        );
    }

    private function makeLinkedChangeReplay(Container $container): LinkedChangeReplay
    {
        return new LinkedChangeReplay(
            $this->isPdo($container)
                ? $container->get(EntryLinkWriter::class)
                : new MemoryHeldLinkLookup($container->get(InMemoryStorage::class)),
            $container->get(LinkedAttributes::class),
        );
    }

    private function makeLinkedLeafWitness(Container $container): LinkedLeafWitness
    {
        return new LinkedLeafWitness(
            $container->get(LinkedValueLookupInterface::class),
            $container->get(LinkedAttributes::class),
            $container->get(Schema::class),
        );
    }

    private function makeEntryIndexReindexer(Container $container): EntryIndexReindexer
    {
        return new EntryIndexReindexer(
            $container->get(ReadEntryInterface::class),
            $container->get(ListEntryInterface::class),
            $container->get(WriteEntryInterface::class),
            $container->get(CurrentSchemaTransaction::class),
            $container->get(DnKeyRebuilderInterface::class),
            $container->get(NamingContextKeyStoreInterface::class),
            $container->get(IndexRebuildStepsInterface::class),
        );
    }

    private function makeIndexRebuildSteps(Container $container): IndexRebuildStepsInterface
    {
        return $this->isPdo($container)
            ? $container->get(SubstringIndexRebuild::class)
            : new NoIndexRebuildSteps();
    }

    /**
     * The schema derived answers the filter translators and the sort-spec builder need about an attribute.
     */
    private function makeAttributeContext(Container $container): AttributeContextInterface
    {
        return new AttributeContext(
            $container->get(Schema::class),
            $container->get(AttributeSyntaxResolver::class),
            $container->get(UndefinedAttributeTypes::class),
        );
    }

    /**
     * The types the schema declares as links, shared by hydration, the write path and the filter translators.
     */
    private function makeLinkedAttributes(Container $container): LinkedAttributes
    {
        $linked = new LinkedAttributes($container->get(Schema::class));
        $linked->assertNoneRequired();
        $linked->assertBacklinksAreDerivable();

        return $linked;
    }

    /**
     * The index forms a store must key values by for its index to answer the rule the evaluator applies.
     */
    private function makeAttributeIndexForms(Container $container): AttributeIndexForms
    {
        $schema = $container->get(Schema::class);

        return new AttributeIndexForms(
            $schema,
            $container->get(EqualityComparatorResolver::class),
        );
    }

    private function makeSortKeyComparator(Container $container): SortKeyComparator
    {
        return new SortKeyComparator($container->get(Schema::class));
    }

    private function makeStorageListOptionsFactory(Container $container): StorageListOptionsFactory
    {
        return new StorageListOptionsFactory(
            $container->get(Schema::class),
            $container->get(ServedSettings::class)->searchLimits->toSearchLimits(),
            $container->get(LinkedAttributes::class),
            $container->get(NamingContextRegistry::class),
        );
    }

    private function makeMemoryLinkApplier(Container $container): MemoryLinkApplier
    {
        return new MemoryLinkApplier($container->get(LinkedAttributes::class));
    }

    private function makeMemoryLinkProjector(Container $container): MemoryLinkProjector
    {
        return new MemoryLinkProjector($container->get(LinkedAttributes::class));
    }

    private function makeMemoryCandidateNarrower(Container $container): MemoryCandidateNarrower
    {
        return new MemoryCandidateNarrower(
            $container->get(Schema::class),
            $container->get(LinkedAttributes::class),
            $container->get(AttributeIndexForms::class),
        );
    }

    /**
     * Keys the attribute a bind name is searched by, which only an attribute search resolver names.
     */
    private function makeMemoryEqualityKeys(Container $container): MemoryEqualityKeys
    {
        return new MemoryEqualityKeys(
            $container->get(Schema::class),
            $container->get(AttributeIndexForms::class),
            self::memoryKeyedAttributes($container),
        );
    }

    /**
     * @return list<string>
     */
    private static function memoryKeyedAttributes(Container $container): array
    {
        $resolver = $container->get(ServerOptions::class)->getIdentityResolver();

        return $resolver instanceof AttributeSearchBindNameResolver
            ? [$resolver->attribute()]
            : [];
    }

    private function makeSchemaAdoption(Container $container): SchemaAdoptionInterface
    {
        return $this->isPdo($container)
            ? new AnySchemaAdoption()
            : new MemorySchemaAdoption(
                $container->get(InMemoryStorage::class)->indexShape(),
                self::memoryKeyedAttributes($container),
            );
    }

    private function makeMemoryEntryLister(Container $container): MemoryEntryLister
    {
        return new MemoryEntryLister(
            $container->get(SortKeyComparator::class),
            $container->get(MemoryCandidateNarrower::class),
            $container->get(MemoryLinkProjector::class),
        );
    }

    /**
     * One instance answers every storage contract, so the entries it holds are not split across several stores.
     *
     * @throws RuntimeException when the configured storage is not one this builds
     */
    private function makeInMemoryStorage(Container $container): InMemoryStorage
    {
        $config = $container->get(ServerOptions::class)->getDatabaseConfig()->getStorageConfig();

        if (!$config instanceof InMemoryStorageConfig) {
            throw new RuntimeException(sprintf(
                'Unsupported storage config "%s".',
                $config::class,
            ));
        }

        return new InMemoryStorage(
            $container->get(LinkedAttributes::class),
            $container->get(MemoryEqualityKeys::class),
            $container->get(MemoryEntryLister::class),
            $container->get(MemoryLinkApplier::class),
            $container->get(MemoryLinkProjector::class),
        );
    }

    private function isPdo(Container $container): bool
    {
        return $container->get(ServerOptions::class)->getDatabaseConfig()->getStorageConfig() instanceof PdoConfig;
    }

    /**
     * The journal the configured storage records its changes in; only resolvable while journaling is enabled.
     *
     * @throws RuntimeException when no change journal is configured
     */
    private function makeChangeJournal(Container $container): ChangeJournalInterface
    {
        $options = $container->get(ServerOptions::class);
        $journalConfig = $options->getChangeJournalConfig()
            ?? throw new RuntimeException('No change journal is configured.');

        return AuditingChangeJournal::wrap(
            $this->isPdo($container)
                ? $container->get(PdoChangeJournal::class)
                : $container->get(InMemoryChangeJournal::class),
            $journalConfig,
            new SecretRedaction($container->get(Schema::class)),
            $this->transactionListeners($container),
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    /**
     * A recorder that keeps nothing when no change journal is configured to append to.
     */
    private function makeChangeRecorder(Container $container): ChangeRecorderInterface
    {
        $options = $container->get(ServerOptions::class);

        if ($options->getChangeJournalConfig() === null) {
            return new UnrecordedChanges();
        }

        return new ChangeRecorder(
            $container->get(ChangeJournalInterface::class),
            $container->get(NamingContextRegistry::class),
            new HeldAdds(),
            $options->getLogger() ?? new NullLogger(),
        );
    }

    private function makeInMemoryChangeJournal(Container $container): InMemoryChangeJournal
    {
        return new InMemoryChangeJournal(
            $container->get(ServerOptions::class)->getReplicationConfig()->getOrigin(),
            transactions: $container->get(InMemoryStorage::class),
        );
    }

    /**
     * The transactions a change is journaled in: the connection's for PDO storage, the store's own otherwise.
     */
    private function transactionListeners(Container $container): TransactionListenersInterface
    {
        return $this->isPdo($container)
            ? $container->get(PdoConnection::class)
            : $container->get(InMemoryStorage::class);
    }
}
