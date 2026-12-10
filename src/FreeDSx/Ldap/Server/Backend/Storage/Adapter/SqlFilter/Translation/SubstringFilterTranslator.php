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

use FreeDSx\Ldap\Schema\Text;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Dialect\SqlFilterDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;

use function array_values;

/**
 * Translates LDAP substring filters against a substring index or the sidecar prefix range.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SubstringFilterTranslator
{
    public function __construct(
        private SqlFilterDialectInterface $dialect,
        private SidecarFilterSql $sidecar,
        private AttributeContextInterface $attributeContext,
        private AttributeIndexForms $indexForms,
        private SubstringIndexInterface $substringIndex,
        private AttributeTargetResolver $targets,
    ) {}

    public function translate(
        SubstringFilter $filter,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        $targets = $this->targets->resolve($filter->getAttribute());

        if (!$targets->isSidecarOnly()) {
            return null;
        }

        if ($filter->getStartsWith() === null && $filter->getContains() === [] && $filter->getEndsWith() === null) {
            return null;
        }
        $indexed = $targets->isSingle()
            ? $this->indexedSubstring(
                $filter,
                $targets->expanded[0],
                $namingContextId,
            )
            : null;

        if ($indexed !== null) {
            return $indexed;
        }
        $prefix = $this->preparedPrefix(
            $filter,
            $targets,
        );
        $sidecar = $this->sidecar->inContext($namingContextId);

        if ($prefix === '') {
            return $sidecar->presence(
                $targets->sidecar,
                false,
            );
        }
        $isExact = $this->isExactSubstring($filter)
            && ($this->attributeContext->isCaseInsensitive($targets->attribute->name) ?? true)
            && !$targets->attribute->hasOption;

        return $sidecar->value(
            $targets->sidecar,
            $this->dialect->prefixCondition(SidecarFilterSql::VALUE_ALIAS),
            $this->dialect->prefixParams($prefix),
            $isExact,
        );
    }

    private function indexedSubstring(
        SubstringFilter $filter,
        string $attribute,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        if ($filter->getStartsWith() !== null) {
            return null;
        }
        $fragments = $this->substringFragments($filter);

        return $fragments === null
            ? null
            : $this->substringIndex->buildSubstringPredicate(
                $attribute,
                $fragments,
                $namingContextId,
            );
    }

    /**
     * @return list<string>|null
     */
    private function substringFragments(SubstringFilter $filter): ?array
    {
        $asserted = array_values($filter->getContains());
        $endsWith = $filter->getEndsWith();

        if ($endsWith !== null) {
            $asserted[] = $endsWith;
        }
        $fragments = [];

        foreach ($asserted as $fragment) {
            $prepared = $this->indexForms->substringFragment(
                $filter->getAttribute(),
                $fragment,
            );

            if ($prepared === null) {
                return null;
            }
            $fragments[] = $prepared;
        }

        return $fragments;
    }

    private function preparedPrefix(
        SubstringFilter $filter,
        AttributeTargets $targets,
    ): string {
        $startsWith = $filter->getStartsWith();

        if ($startsWith === null) {
            return '';
        }
        $sharesKey = $targets->isSingle() || $this->indexForms->sharesEqualityKey(
            $targets->attribute->raw,
            $targets->expanded,
        );

        if (!$sharesKey) {
            return '';
        }

        // Only a prefix-anchored match is a valid superset under sidecar truncation.
        $fragment = $this->indexForms->fragment(
            $targets->attribute->raw,
            $startsWith,
        );

        return $fragment === null
            ? ''
            : SqlFilterUtility::truncate($fragment);
    }

    private function isExactSubstring(SubstringFilter $filter): bool
    {
        $startsWith = $filter->getStartsWith();

        if ($startsWith === null || $filter->getContains() !== [] || $filter->getEndsWith() !== null) {
            return false;
        }

        return Text::isAscii($startsWith)
            && Text::isUtf8($startsWith)
            && Text::lengthOf($startsWith) <= SqlFilterUtility::MAX_INDEXED_VALUE_CHARS;
    }
}
