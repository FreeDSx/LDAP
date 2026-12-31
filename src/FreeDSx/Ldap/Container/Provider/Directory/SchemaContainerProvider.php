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
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSetChecks;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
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
            // A reloader may change these options in place after the schema is read.
            ResolvedSchema::class => static fn(Container $c): ResolvedSchema => new ResolvedSchema(
                $c->get(ServerOptions::class)->getSchema(),
                $c->get(ServerOptions::class)->getSchemaConfig()->getChangedAt(),
            ),
            SchemaSetChecks::class => $this->makeSchemaSetChecks(...),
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
            new DistinctDescriptionsCheck(),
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
            new ValueLimitCheck(
                $container->get(Schema::class),
                $container->get(LinkedAttributes::class),
                $container->get(ServedSettings::class)->entryLimits->getMaxAttributeValues(),
            ),
            new ValueSizeCheck($container->get(ValueSizeLimits::class)),
        ];
    }
}
