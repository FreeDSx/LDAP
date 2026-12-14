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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Matching\EquivalentValues;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\ChangeRefusedException;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;

/**
 * Applies attribute changes (ADD / DELETE / REPLACE) to an Entry.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class UpdateOperation
{
    public function __construct(
        private EqualityComparatorResolver $equalityResolver,
    ) {}

    /**
     * @throws ChangeRefusedException
     */
    public function execute(
        Entry $entry,
        UpdateCommand $command,
    ): Entry {
        $attributes = IndexedEntryAttributes::fromEntry($entry);

        foreach ($command->changes as $key => $change) {
            try {
                $this->applyChange(
                    $attributes,
                    $change,
                );
            } catch (OperationException $e) {
                throw new ChangeRefusedException(
                    $key,
                    $e,
                );
            }
        }

        return $attributes->toEntry();
    }

    /**
     * @throws OperationException
     */
    private function applyChange(
        IndexedEntryAttributes $attributes,
        Change $change,
    ): void {
        match ($change->getType()) {
            Change::TYPE_ADD => $this->applyAdd(
                $attributes,
                $change,
            ),
            Change::TYPE_DELETE => $this->applyDelete(
                $attributes,
                $change,
            ),
            Change::TYPE_REPLACE => $this->applyReplace(
                $attributes,
                $change,
            ),
            default => throw new OperationException(
                sprintf(
                    'Unknown modify change type: %d.',
                    $change->getType(),
                ),
                ResultCode::PROTOCOL_ERROR,
            ),
        };
    }

    private function applyAdd(
        IndexedEntryAttributes $attributes,
        Change $change,
    ): void {
        $attribute = $change->getAttribute();
        $values = $attribute->getValues();

        // Legal to encode, but it would leave an attribute holding no values, which an entry cannot carry.
        if ($values === []) {
            throw new OperationException(
                sprintf('The add of attribute "%s" requires values.', $attribute->getName()),
                ResultCode::PROTOCOL_ERROR,
            );
        }
        $existing = $attributes->get($attribute);

        if ($existing === null) {
            $attributes->appendNew($attribute);

            return;
        }
        $held = EquivalentValues::of(
            $this->equalityResolver->for($attribute->getName()),
            $existing->getValues(),
        );

        foreach ($values as $value) {
            if ($held->containsEquivalentOf($value)) {
                throw new OperationException(
                    sprintf('Attribute "%s" already contains the given value.', $attribute->getName()),
                    ResultCode::ATTRIBUTE_OR_VALUE_EXISTS,
                );
            }
        }
        $attributes->addValues(
            $attribute,
            $values,
        );
    }

    /**
     * @throws OperationException
     */
    private function applyDelete(
        IndexedEntryAttributes $attributes,
        Change $change,
    ): void {
        $attribute = $change->getAttribute();
        $values = $attribute->getValues();

        if ($values === []) {
            $this->deleteWholeAttribute(
                $attributes,
                $attribute,
            );

            return;
        }
        $this->deleteSpecificValues(
            $attributes,
            $attribute,
            $values,
        );
    }

    /**
     * @throws OperationException
     */
    private function deleteWholeAttribute(
        IndexedEntryAttributes $attributes,
        Attribute $attribute,
    ): void {
        if ($attributes->get($attribute) === null) {
            throw new OperationException(
                sprintf('Attribute "%s" does not exist.', $attribute->getName()),
                ResultCode::NO_SUCH_ATTRIBUTE,
            );
        }

        if ($attributes->hasRdnAttribute($attribute->getName())) {
            throw new OperationException(
                sprintf('Attribute "%s" is the RDN attribute and cannot be removed.', $attribute->getName()),
                ResultCode::NOT_ALLOWED_ON_RDN,
            );
        }
        $attributes->remove($attribute);
    }

    /**
     * @param string[] $values
     *
     * @throws OperationException
     */
    private function deleteSpecificValues(
        IndexedEntryAttributes $attributes,
        Attribute $attribute,
        array $values,
    ): void {
        $existing = $attributes->get($attribute);

        if ($existing === null) {
            throw new OperationException(
                sprintf('Attribute "%s" does not exist.', $attribute->getName()),
                ResultCode::NO_SUCH_ATTRIBUTE,
            );
        }
        $rdnValue = $attributes->rdnValueOf($attribute->getName());
        $comparator = $this->equalityResolver->for($attribute->getName());
        $held = EquivalentValues::of(
            $comparator,
            $existing->getValues(),
        );
        $matched = [];

        foreach ($values as $value) {
            $matches = $held->matching($value);

            if ($matches === []) {
                throw new OperationException(
                    sprintf('The given value does not exist in attribute "%s".', $attribute->getName()),
                    ResultCode::NO_SUCH_ATTRIBUTE,
                );
            }

            if ($rdnValue !== null && $comparator->equals($value, $rdnValue)) {
                throw new OperationException(
                    sprintf(
                        'The RDN value of attribute "%s" cannot be removed.',
                        $attribute->getName(),
                    ),
                    ResultCode::NOT_ALLOWED_ON_RDN,
                );
            }

            // Keyed by position: two requested values naming one stored value remove it once.
            $matched += $matches;
        }
        $attributes->removeValues(
            $attribute,
            array_values($matched),
        );
    }

    /**
     * @throws OperationException
     */
    private function applyReplace(
        IndexedEntryAttributes $attributes,
        Change $change,
    ): void {
        $attribute = $change->getAttribute();
        $values = $attribute->getValues();

        if ($values === []) {
            $this->clearAttribute(
                $attributes,
                $attribute,
            );

            return;
        }
        $rdnValue = $attributes->rdnValueOf($attribute->getName());

        if ($rdnValue !== null) {
            $this->checkRetainsRdnValue(
                $attribute,
                $values,
                $rdnValue,
            );
        }
        $attributes->replace($attribute);
    }

    /**
     * @param string[] $values
     *
     * @throws OperationException
     */
    private function checkRetainsRdnValue(
        Attribute $attribute,
        array $values,
        string $rdnValue,
    ): void {
        $replacement = EquivalentValues::of(
            $this->equalityResolver->for($attribute->getName()),
            $values,
        );

        if ($replacement->containsEquivalentOf($rdnValue)) {
            return;
        }

        throw new OperationException(
            sprintf(
                'Replacing attribute "%s" must retain its RDN value.',
                $attribute->getName(),
            ),
            ResultCode::NOT_ALLOWED_ON_RDN,
        );
    }

    /**
     * @throws OperationException
     */
    private function clearAttribute(
        IndexedEntryAttributes $attributes,
        Attribute $attribute,
    ): void {
        if ($attributes->hasRdnAttribute($attribute->getName())) {
            throw new OperationException(
                sprintf('Attribute "%s" is the RDN attribute and cannot be cleared.', $attribute->getName()),
                ResultCode::NOT_ALLOWED_ON_RDN,
            );
        }
        $attributes->remove($attribute);
    }
}
