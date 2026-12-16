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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

use function array_keys;
use function array_map;
use function count;

/**
 * Expands an asserted attribute description into validated sidecar, forward-link, and back-link targets.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AttributeTargetResolver
{
    public function __construct(
        private AttributeContextInterface $attributeContext,
        private LinkedAttributes $linked,
    ) {}

    public function resolve(string $rawAttribute): AttributeTargets
    {
        $attribute = ValidatedAttribute::from($rawAttribute);
        $expanded = $this->expand($attribute->name);
        [$sidecar, $forward, $backward] = $this->partition(
            $expanded,
            $attribute->hasOption,
        );

        return new AttributeTargets(
            $attribute,
            $expanded,
            $sidecar,
            $forward,
            $backward,
        );
    }

    /**
     * @return non-empty-list<string>
     */
    private function expand(string $validatedName): array
    {
        $expanded = $this->attributeContext->subtypePrimaryNames($validatedName);

        if ($expanded === []) {
            return [$validatedName];
        }

        return array_map(
            SqlFilterUtility::validateAttribute(...),
            $expanded,
        );
    }

    /**
     * @param non-empty-list<string> $attributes
     *
     * @return array{list<string>, list<string>, list<string>}
     */
    private function partition(
        array $attributes,
        bool $hasOption,
    ): array {
        if (count($attributes) === 1) {
            return $this->partitionSingle(
                $attributes[0],
                $hasOption,
            );
        }
        $sidecar = [];
        $forward = [];
        $backward = [];

        foreach ($attributes as $attribute) {
            if ($this->linksValuesOf($attribute)) {
                $forward[] = $attribute;

                continue;
            }
            $reversed = $this->reversedBy(
                $attribute,
                $hasOption,
            );

            if ($reversed !== null) {
                $backward[$reversed] = true;

                continue;
            }
            $sidecar[] = $attribute;
        }

        return [
            $sidecar,
            $forward,
            array_keys($backward),
        ];
    }

    /**
     * @return array{list<string>, list<string>, list<string>}
     */
    private function partitionSingle(
        string $attribute,
        bool $hasOption,
    ): array {
        if ($this->linksValuesOf($attribute)) {
            return [[], [$attribute], []];
        }
        $reversed = $this->reversedBy(
            $attribute,
            $hasOption,
        );

        if ($reversed !== null) {
            return [[], [], [$reversed]];
        }

        return [[$attribute], [], []];
    }

    private function linksValuesOf(string $attributeDescription): bool
    {
        return $this->linked->links(new Attribute($attributeDescription));
    }

    /**
     * The linked type a back-link reverses, which no option bearing form of it holds a value of.
     */
    private function reversedBy(
        string $attributeDescription,
        bool $hasOption,
    ): ?string {
        $attribute = new Attribute($attributeDescription);

        return !$hasOption && $this->linked->isBacklink($attribute)
            ? $this->linked->linkedBy($attribute->getName())
            : null;
    }
}
