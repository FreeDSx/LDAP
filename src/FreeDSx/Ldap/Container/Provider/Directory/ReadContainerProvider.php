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
use FreeDSx\Ldap\Schema\Matching\Comparator\BitMaskComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseExactComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\IntegerComparator;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\SubtreeEnumerator;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\CompareEvaluator;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\AssertionPreconditions;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\EntryValueSelector;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\FilterPlanner;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\ItemRules;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluator;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Link\BacklinkReader;
use FreeDSx\Ldap\Server\Backend\Storage\Link\GroupMembership;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchStreamBuilder;
use FreeDSx\Ldap\Server\Backend\Storage\Search\StorageListOptionsFactory;
use FreeDSx\Ldap\Server\Backend\StorageReadBackend;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;

/**
 * Registers what finds, filters and compares the entries of the directory.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ReadContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            FilterEvaluatorInterface::class => $this->makeFilterEvaluator(...),
            AssertionPreconditions::class => $this->makeAssertionPreconditions(...),
            ItemRules::class => $this->makeItemRules(...),
            EntryValueSelector::class => $this->makeEntryValueSelector(...),
            FilterPlanner::class => $this->makeFilterPlanner(...),
            DerivedResolver::class => $this->makeDerivedResolver(...),
            BacklinkReader::class => $this->makeBacklinkReader(...),
            SearchStreamBuilder::class => $this->makeSearchStreamBuilder(...),
            NamingContextRegistry::class => $this->makeNamingContextRegistry(...),
            EntryLocator::class => static fn(Container $c): EntryLocator => new EntryLocator(
                $c->get(ReadEntryInterface::class),
                $c->get(NamingContextRegistry::class),
            ),
            AliasResolver::class => static fn(Container $c): AliasResolver => new AliasResolver(
                $c->get(ReadEntryInterface::class),
            ),
            SubtreeEnumerator::class => static fn(Container $c): SubtreeEnumerator => new SubtreeEnumerator(
                $c->get(ListEntryInterface::class),
            ),
            StorageReadBackend::class => $this->makeBackend(...),
            CompareEvaluator::class => $this->makeCompareEvaluator(...),
            GroupMembership::class => $this->makeGroupMembership(...),
            ReadBackendInterface::class => static fn(Container $c): ReadBackendInterface => $c->get(StorageReadBackend::class),
        ];
    }

    private function makeFilterEvaluator(Container $container): FilterEvaluator
    {
        return new FilterEvaluator(
            $container->get(AssertionPreconditions::class),
            $container->get(FilterPlanner::class),
            $container->get(EntryValueSelector::class),
        );
    }

    private function makeFilterPlanner(Container $container): FilterPlanner
    {
        return new FilterPlanner(
            $container->get(AssertionPreconditions::class),
            $container->get(ItemRules::class),
            $container->get(EqualityComparatorResolver::class),
        );
    }

    private function makeEntryValueSelector(Container $container): EntryValueSelector
    {
        return new EntryValueSelector(
            $container->get(Schema::class),
            $container->get(DerivedResolver::class),
        );
    }

    private function makeAssertionPreconditions(Container $container): AssertionPreconditions
    {
        return new AssertionPreconditions(
            $container->get(Schema::class),
            $container->get(AttributeSyntaxResolver::class),
            $container->get(UndefinedAttributeTypes::class),
        );
    }

    private function makeItemRules(Container $container): ItemRules
    {
        return new ItemRules(
            $container->get(Schema::class),
            $container->get(EqualityComparatorResolver::class),
            new CaseIgnoreComparator(),
            new CaseExactComparator(),
            new IntegerComparator(),
            new BitMaskComparator(requireAllBits: true),
            new BitMaskComparator(requireAllBits: false),
        );
    }

    private function makeDerivedResolver(Container $container): DerivedResolver
    {
        return new DerivedResolver($container->get(ReadEntryInterface::class));
    }

    /**
     * Back-links are read under the server's default link cap, as a search reads them.
     */
    private function makeBacklinkReader(Container $container): BacklinkReader
    {
        return new BacklinkReader(
            $container->get(ReadEntryInterface::class),
            $container->get(LinkedAttributes::class)->backlinks(),
            EntryProjection::linkCapFor(
                $container->get(ServedSettings::class)->searchLimits->toSearchLimits()->maxLinkedValues(),
            ),
        );
    }

    /**
     * Streams search results, post-filtering on the shared evaluator so matching rules follow the configured schema.
     */
    private function makeSearchStreamBuilder(Container $container): SearchStreamBuilder
    {
        return new SearchStreamBuilder(
            $container->get(ServedSettings::class)->searchLimits->toSearchLimits(),
            $container->get(FilterEvaluatorInterface::class),
            $container->get(DerivedResolver::class),
            $container->get(LinkedLeafWitness::class),
        );
    }

    /**
     * Spelled in the schema's primary type names, as every DN a write places is.
     */
    private function makeNamingContextRegistry(Container $container): NamingContextRegistry
    {
        return NamingContextRegistry::forServer(array_map(
            $container->get(AttributeTypeSpelling::class)->dn(...),
            $container->get(ServerOptions::class)->getDatabaseConfig()->getNamingContexts(),
        ));
    }

    private function makeBackend(Container $container): StorageReadBackend
    {
        return new StorageReadBackend(
            reader: $container->get(ReadEntryInterface::class),
            lister: $container->get(ListEntryInterface::class),
            searchStream: $container->get(SearchStreamBuilder::class),
            listOptions: $container->get(StorageListOptionsFactory::class),
            locator: $container->get(EntryLocator::class),
            comparer: $container->get(CompareEvaluator::class),
            membership: $container->get(GroupMembership::class),
        );
    }

    private function makeGroupMembership(Container $container): GroupMembership
    {
        return new GroupMembership(
            $container->get(LinkedValueLookupInterface::class),
            $container->get(LinkedAttributes::class)->backlinks(),
            $container->get(CompareEvaluator::class),
        );
    }

    private function makeCompareEvaluator(Container $container): CompareEvaluator
    {
        return new CompareEvaluator(
            $container->get(FilterEvaluatorInterface::class),
            $container->get(LinkedLeafWitness::class),
        );
    }
}
