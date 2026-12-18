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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

use function array_unique;
use function array_values;
use function ksort;
use function sort;

/**
 * What an in-memory store's indexes are keyed by, which a configuration must share to read them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class MemoryIndexShape
{
    /**
     * @param array<string, array{string, bool}> $linked the primary name each linked attribute's links are keyed
     *     under and whether its values carry a uid, by lowercased name
     * @param list<string> $reversed the primary names of the linked attributes a back-link reverses
     * @param array<string, string> $spellings each spelling of an equality indexed attribute, to its primary name
     * @param array<string, string> $rules the equality rule each equality indexed attribute is keyed by
     */
    private function __construct(
        private array $linked,
        private array $reversed,
        private array $spellings,
        private array $rules,
    ) {}

    public static function of(
        LinkedAttributes $linkedAttributes,
        MemoryEqualityKeys $equalityKeys,
    ): self {
        $linked = [];
        foreach ($linkedAttributes->names() as $name) {
            $linked[$name] = [
                self::primaryKey(
                    $linkedAttributes,
                    $name,
                ),
                $linkedAttributes->carriesUid($name),
            ];
        }
        ksort($linked);

        $reversed = [];
        foreach ($linkedAttributes->backlinks()->linkedNames() as $name) {
            $reversed[] = self::primaryKey(
                $linkedAttributes,
                $name,
            );
        }
        $reversed = array_values(array_unique($reversed));
        sort($reversed);

        $spellings = $equalityKeys->spellings();
        ksort($spellings);

        $rules = $equalityKeys->rules();
        ksort($rules);

        return new self(
            $linked,
            $reversed,
            $spellings,
            $rules,
        );
    }

    public function equals(self $other): bool
    {
        return $this->linked === $other->linked
            && $this->reversed === $other->reversed
            && $this->spellings === $other->spellings
            && $this->rules === $other->rules;
    }

    private static function primaryKey(
        LinkedAttributes $linkedAttributes,
        string $name,
    ): string {
        return Attribute::normalizeName($linkedAttributes->primaryName($name));
    }
}
