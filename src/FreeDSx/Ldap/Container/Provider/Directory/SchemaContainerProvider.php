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
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Container\OpenedStorage;
use FreeDSx\Ldap\Container\Provider\ContainerProviderInterface;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\Check\AllowedAttributesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\AttributeSyntaxCheck;
use FreeDSx\Ldap\Schema\Validation\Check\DefinedAttributeTypesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\DefinedObjectClassesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\DistinctDescriptionsCheck;
use FreeDSx\Ldap\Schema\Validation\Check\EquivalentValuesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\NamingAttributesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\NoUserModificationCheck;
use FreeDSx\Ldap\Schema\Validation\Check\RdnSyntaxCheck;
use FreeDSx\Ldap\Schema\Validation\Check\RequiredAttributesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\SchemaCheckInterface;
use FreeDSx\Ldap\Schema\Validation\Check\SingleValueCheck;
use FreeDSx\Ldap\Schema\Validation\Check\StructuralClassChangeCheck;
use FreeDSx\Ldap\Schema\Validation\Check\StructuralClassCheck;
use FreeDSx\Ldap\Schema\Validation\Check\ValueLimitCheck;
use FreeDSx\Ldap\Schema\Validation\Check\ValueSizeCheck;
use FreeDSx\Ldap\Schema\Validation\SchemaValidator;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Schema\Validation\ValueSizeLimits;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\AttributeTypesCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\AttributeUsageCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\DistinctDefinitionsCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\NotReservedCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\NotShippedCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ObjectClassNamesCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\OwnParentCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ParentKindCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ParentUsageCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ReferencesCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ServerMatchingRulesCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\UnrestrictedBackLinkCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\UnrestrictedParentCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\WellFormedOIDsCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\InitialSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaAssembly;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSetChecks;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\ServedSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\ServerOptions;

/**
 * Registers the schema a directory server uses and what validates entries against it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SchemaContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            ResolvedSchema::class => $this->makeResolvedSchema(...),
            SchemaSetChecks::class => $this->makeSchemaSetChecks(...),
            SchemaAssembly::class => static fn(Container $c): SchemaAssembly => new SchemaAssembly(
                $c->get(ServerOptions::class)->getSchema(),
                $c->get(SchemaSetChecks::class),
            ),
            InitialSchemas::class => $this->makeInitialSchemas(...),
            StoredSchemas::class => static fn(Container $c): StoredSchemas => new StoredSchemas(
                $c->get(ReadEntryInterface::class),
                $c->get(ListEntryInterface::class),
            ),
            SchemaFingerprintRecorder::class => static fn(Container $c): SchemaFingerprintRecorder
                => new SchemaFingerprintRecorder(
                    $c->get(StoredSchemas::class),
                    $c->get(SchemaFingerprintStoreInterface::class),
                ),
            ServedSchemas::class => $this->makeServedSchemas(...),
            Schema::class => static fn(Container $c): Schema => $c->get(ResolvedSchema::class)->schema,
            AttributeTypeSpelling::class => static fn(Container $c): AttributeTypeSpelling => new AttributeTypeSpelling(
                $c->get(Schema::class),
            ),
            ValueSizeLimits::class => static fn(Container $c): ValueSizeLimits => new ValueSizeLimits(
                $c->get(Schema::class),
                $c->get(ServedSettings::class)->entryLimits->getMaxValueBytes(),
            ),
            UndefinedAttributeTypes::class => $this->makeUndefinedAttributeTypes(...),
            SchemaValidator::class => $this->buildSchemaValidator(...),
            AttributeSyntaxResolver::class => $this->makeAttributeSyntaxResolver(...),
            EqualityComparatorResolver::class => $this->makeEqualityComparatorResolver(...),
        ];
    }

    /**
     * In-memory storage is empty when the server starts and takes the configured sets.
     */
    private function makeResolvedSchema(Container $container): ResolvedSchema
    {
        $options = $container->get(ServerOptions::class);

        if (!$options->getDatabaseConfig()->getStorageConfig() instanceof PdoConfig) {
            return $container->get(InitialSchemas::class)->resolved();
        }
        $schemas = $container->get(ServedSchemas::class);

        return $container->get(StartupTaskRunnerInterface::class)->run(
            $options->getReplicationConfig()->isConsumer()
                ? $schemas->readOrLastUsable(...)
                : $schemas->read(...),
        );
    }

    private function makeSchemaSetChecks(): SchemaSetChecks
    {
        return new SchemaSetChecks(
            forNew: [
                new WellFormedOIDsCheck(),
                new NotShippedCheck(),
                new NotReservedCheck(),
                new ServerMatchingRulesCheck(),
                new UnrestrictedParentCheck(),
                new UnrestrictedBackLinkCheck(),
                new AttributeUsageCheck(),
                new ParentUsageCheck(),
                new ParentKindCheck(),
            ],
            forEvery: [
                new DistinctDefinitionsCheck(),
                new ReferencesCheck(),
                new AttributeTypesCheck(),
                new ObjectClassNamesCheck(),
                new OwnParentCheck(),
            ],
        );
    }

    /**
     * A replica only ever gets its sets from the provider.
     */
    private function makeInitialSchemas(Container $container): InitialSchemas
    {
        $options = $container->get(ServerOptions::class);

        return new InitialSchemas(
            $options->getReplicationConfig()->isConsumer()
                ? []
                : $options->getInitialSettings()->getSchemas(),
            $container->get(SchemaAssembly::class),
            $container->get(ClockInterface::class),
        );
    }

    private function makeServedSchemas(Container $container): ServedSchemas
    {
        return new ServedSchemas(
            $this->makeSchemaReader($container),
            $container->get(InitialSchemas::class),
            $container->get(SchemaAssembly::class),
            $container->get(ClockInterface::class),
        );
    }

    /**
     * Reads PDO storage under the shipped schema because its own graph cannot be built before the schema is known.
     */
    private function makeSchemaReader(Container $container): StoredSchemas
    {
        $options = $container->get(ServerOptions::class);

        if (!$options->getDatabaseConfig()->getStorageConfig() instanceof PdoConfig) {
            return $container->get(StoredSchemas::class);
        }
        $shipped = new ResolvedSchema(
            $container->get(SchemaAssembly::class)->shipped,
            $container->get(ClockInterface::class)->now(),
        );

        return $container->get(ContainerReloadFactory::class)
            ->rebuild(
                $options,
                [ResolvedSchema::class => $shipped] + $container->get(OpenedStorage::class)->instances(),
            )
            ->get(StoredSchemas::class);
    }

    private function makeUndefinedAttributeTypes(Container $container): UndefinedAttributeTypes
    {
        return new UndefinedAttributeTypes(
            $container->get(Schema::class),
            $container->get(ServerOptions::class)->getSchemaValidationMode(),
        );
    }

    private function makeAttributeSyntaxResolver(Container $container): AttributeSyntaxResolver
    {
        return new AttributeSyntaxResolver(
            $container->get(Schema::class),
        );
    }

    private function makeEqualityComparatorResolver(Container $container): EqualityComparatorResolver
    {
        return new EqualityComparatorResolver(
            $container->get(Schema::class),
        );
    }

    /**
     * Always built, since the storage limits hold even when validation is Off.
     */
    private function buildSchemaValidator(Container $container): SchemaValidator
    {
        $syntaxResolver = $container->get(AttributeSyntaxResolver::class);

        return new SchemaValidator(
            $container->get(Schema::class),
            $container->get(ServerOptions::class)->getSchemaValidationMode(),
            $syntaxResolver,
            $this->makeSchemaChecks(
                $container,
                $syntaxResolver,
            ),
            $this->makeLimitChecks($container),
        );
    }

    /**
     * Every write runs these in one order, so the first violation decides its result code the same way for each.
     *
     * @return list<SchemaCheckInterface>
     */
    private function makeSchemaChecks(
        Container $container,
        AttributeSyntaxResolver $syntaxResolver,
    ): array {
        $schema = $container->get(Schema::class);

        return [
            // Ahead of the value syntax check, which reports the same value with the less specific code.
            new RdnSyntaxCheck($syntaxResolver),
            new AttributeSyntaxCheck($syntaxResolver),
            new NoUserModificationCheck($schema),
            new EquivalentValuesCheck($container->get(EqualityComparatorResolver::class)),
            new NamingAttributesCheck($schema),
            new StructuralClassChangeCheck(),
            new StructuralClassCheck(),
            new RequiredAttributesCheck($schema),
            new DefinedAttributeTypesCheck($schema),
            new DefinedObjectClassesCheck($schema),
            new AllowedAttributesCheck($schema),
            new SingleValueCheck($schema),
        ];
    }

    /**
     * What an entry may hold, which every validation mode enforces since it guards storage rather than the data model.
     *
     * @return list<SchemaCheckInterface>
     */
    private function makeLimitChecks(Container $container): array
    {
        return [
            new DistinctDescriptionsCheck(),
            new ValueLimitCheck(
                $container->get(Schema::class),
                $container->get(LinkedAttributes::class),
                $container->get(ServedSettings::class)->entryLimits->getMaxAttributeValues(),
            ),
            new ValueSizeCheck($container->get(ValueSizeLimits::class)),
        ];
    }
}
