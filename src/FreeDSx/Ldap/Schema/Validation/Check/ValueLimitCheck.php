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

namespace FreeDSx\Ldap\Schema\Validation\Check;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\ObjectClassChain;
use FreeDSx\Ldap\Schema\Validation\RuleViolation;
use FreeDSx\Ldap\Schema\Validation\SchemaRule;
use FreeDSx\Ldap\Schema\Validation\SchemaWrite;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;

use function count;
use function sprintf;

/**
 * A type a write supplies may hold no more values, across its option forms, than its cap or else the server default.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ValueLimitCheck implements SchemaCheckInterface
{
    private const MAX_REMEMBERED_TYPES = 1024;

    /**
     * Keyed on the base type, resolved on first use since the schema is fixed after startup.
     *
     * @var BoundedMemo<string, int>
     */
    private readonly BoundedMemo $valueLimits;

    public function __construct(
        private readonly Schema $schema,
        private readonly LinkedAttributes $linked,
        private readonly int $maxValues,
    ) {
        $this->valueLimits = new BoundedMemo(
            self::MAX_REMEMBERED_TYPES,
            MemoScope::Process,
            $this->resolveValueLimit(...),
        );
    }

    public function check(
        SchemaWrite $write,
        ObjectClassChain $classes,
    ): array {
        $touched = $this->touchedTypes($write);
        $counts = [];
        $names = [];

        foreach ($write->entry->getAttributes() as $attribute) {
            // Values held apart from the entry cost one row each, so their count is not what this bounds.
            if ($this->linked->heldApart($attribute)) {
                continue;
            }
            $type = $this->typeOf($attribute->getName());

            // An attribute left alone keeps what it holds, or a full entry would refuse recording a failed bind.
            if ($touched !== null && !isset($touched[$type])) {
                continue;
            }
            // Option forms share their type's count, or each new option would bring a fresh allowance.
            $counts[$type] = ($counts[$type] ?? 0) + count($attribute->getValues());
            $names[$type] ??= $attribute->getName();
        }

        foreach ($counts as $type => $count) {
            $limit = $this->valueLimits->for(Attribute::normalizeName($names[$type]));

            if ($limit === AttributeType::EXTENSION_UNLIMITED_VALUES || $count <= $limit) {
                continue;
            }

            return [
                new RuleViolation(
                    SchemaRule::ValueLimit,
                    ResultCode::ADMIN_LIMIT_EXCEEDED,
                    sprintf(
                        'Attribute "%s" holds %d values, which is beyond the limit of %d.',
                        $names[$type],
                        $count,
                        $limit,
                    ),
                ),
            ];
        }

        return [];
    }

    /**
     * The types a write supplies values for, or null on an add, which supplies every one.
     *
     * @return array<string, true>|null
     */
    private function touchedTypes(SchemaWrite $write): ?array
    {
        if ($write->operation === OperationType::Add) {
            return null;
        }
        $types = [];

        foreach ($write->suppliedNames() as $name) {
            $types[$this->typeOf($name)] = true;
        }

        return $types;
    }

    /**
     * The schema's OID for a type, or its folded name when the schema does not define it, which any spelling matches.
     */
    private function typeOf(string $name): string
    {
        $folded = Attribute::normalizeName($name);

        return $this->schema->getAttributeType($folded)->oid ?? $folded;
    }

    private function resolveValueLimit(string $type): int
    {
        return $this->schema->getAttributeType($type)?->maxValues() ?? $this->maxValues;
    }
}
