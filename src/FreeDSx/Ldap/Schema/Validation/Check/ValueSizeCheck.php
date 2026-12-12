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
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\ObjectClassChain;
use FreeDSx\Ldap\Schema\Validation\RuleViolation;
use FreeDSx\Ldap\Schema\Validation\SchemaRule;
use FreeDSx\Ldap\Schema\Validation\SchemaWrite;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;
use Generator;

use function sprintf;
use function strlen;

/**
 * A value a write supplies may take no more bytes than its type's cap, or the server default when it declares none.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ValueSizeCheck implements SchemaCheckInterface
{
    private const MAX_REMEMBERED_TYPES = 1024;

    /**
     * Keyed on the base type, resolved on first use since the schema is fixed after startup.
     *
     * @var BoundedMemo<string, int>
     */
    private readonly BoundedMemo $sizeLimits;

    public function __construct(
        private readonly Schema $schema,
        private readonly int $maxValueBytes,
    ) {
        $this->sizeLimits = new BoundedMemo(
            self::MAX_REMEMBERED_TYPES,
            MemoScope::Process,
            $this->resolveSizeLimit(...),
        );
    }

    public function check(
        SchemaWrite $write,
        ObjectClassChain $classes,
    ): array {
        foreach ($this->suppliedValues($write) as $type => $value) {
            $limit = $this->sizeLimits->for(Attribute::normalizeName($type));
            $size = strlen($value);

            if ($limit === AttributeType::EXTENSION_UNLIMITED_VALUES || $size <= $limit) {
                continue;
            }

            return [
                new RuleViolation(
                    SchemaRule::ValueSize,
                    ResultCode::ADMIN_LIMIT_EXCEEDED,
                    sprintf(
                        'A value of attribute "%s" is %d bytes, which is beyond the limit of %d.',
                        $type,
                        $size,
                        $limit,
                    ),
                ),
            ];
        }

        return [];
    }

    /**
     * Only what the write supplies, since a value stored under a higher limit must not refuse an unrelated change.
     *
     * @return Generator<string, string>
     */
    private function suppliedValues(SchemaWrite $write): Generator
    {
        if ($write->operation === OperationType::ModifyDn) {
            foreach ($write->entry->getDn()->getRdn()->getAll() as $component) {
                yield $component->getName() => Rdn::unescape($component->getValue());
            }

            return;
        }
        $attributes = $write->operation === OperationType::Add
            ? $write->entry->getAttributes()
            : $this->addedAttributes($write->changes);

        foreach ($attributes as $attribute) {
            foreach ($attribute->getValues() as $value) {
                yield $attribute->getName() => $value;
            }
        }
    }

    /**
     * @param Change[] $changes
     *
     * @return list<Attribute>
     */
    private function addedAttributes(array $changes): array
    {
        $attributes = [];

        foreach ($changes as $change) {
            if ($change->isAdd() || $change->isReplace()) {
                $attributes[] = $change->getAttribute();
            }
        }

        return $attributes;
    }

    private function resolveSizeLimit(string $type): int
    {
        return $this->schema->getAttributeType($type)?->maxValueBytes() ?? $this->maxValueBytes;
    }
}
