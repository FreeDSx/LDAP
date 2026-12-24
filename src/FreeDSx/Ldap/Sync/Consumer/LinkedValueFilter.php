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

namespace FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use Psr\Log\LoggerInterface;

use function array_filter;
use function array_values;
use function count;

/**
 * Leaves out the replicated linked values a replica cannot store.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LinkedValueFilter
{
    public function __construct(
        private LinkedAttributes $linked,
        private ServerOwnedLinkTargets $serverOwnedTargets,
        private ?LoggerInterface $logger = null,
    ) {}

    /**
     * The entry without the linked values no store could keep, copied only when one is left out.
     */
    public function storable(Entry $entry): Entry
    {
        $filtered = null;

        foreach ($entry->getAttributes() as $attribute) {
            if (!$this->linked->links($attribute)) {
                continue;
            }
            $kept = $this->keptValuesOf(
                $attribute,
                $entry,
            );

            if (count($kept) === count($attribute->getValues())) {
                continue;
            }

            $filtered ??= $entry->makeCopy();
            $this->keep(
                $filtered,
                $attribute->getDescription(),
                $kept,
            );
        }

        return $filtered ?? $entry;
    }

    /**
     * @return list<string>
     */
    private function keptValuesOf(
        Attribute $attribute,
        Entry $entry,
    ): array {
        $storable = $this->storableValuesOf($attribute);
        $kept = $this->localValuesOf(
            $attribute->getDescription(),
            $storable,
        );

        if (count($storable) < count($attribute->getValues())) {
            $this->leftOut(
                'A replicated value carries a uid longer than can be stored and was left out.',
                $entry,
                $attribute,
            );
        }
        // The provider's own entries are never replicated, and a value naming one would name this server's instead.
        if (count($kept) < count($storable)) {
            $this->leftOut(
                'A replicated value names an entry in a server-owned naming context and was left out.',
                $entry,
                $attribute,
            );
        }

        return $kept;
    }

    /**
     * @return list<string>
     */
    private function storableValuesOf(Attribute $attribute): array
    {
        $values = array_values($attribute->getValues());

        if (!$this->linked->carriesUid($attribute->getName())) {
            return $values;
        }

        return array_values(array_filter(
            $values,
            fn(string $value): bool => $this->linked->targetOf(
                $attribute->getName(),
                $value,
            )->isStorable(),
        ));
    }

    /**
     * @param list<string> $values
     * @return list<string>
     */
    private function localValuesOf(
        string $name,
        array $values,
    ): array {
        return array_values(array_filter(
            $values,
            fn(string $value): bool => !$this->serverOwnedTargets->isServerOwned(
                $name,
                $value,
            ),
        ));
    }

    private function leftOut(
        string $message,
        Entry $entry,
        Attribute $attribute,
    ): void {
        $this->logger?->warning(
            $message,
            [
                'dn' => $entry->getDn()->toString(),
                'attribute' => $attribute->getName(),
            ],
        );
    }

    /**
     * @param list<string> $values
     */
    private function keep(
        Entry $entry,
        string $name,
        array $values,
    ): void {
        if ($values === []) {
            $entry->reset($name);

            return;
        }

        $entry->set(
            $name,
            ...$values,
        );
    }
}
