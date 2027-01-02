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

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit;

use FreeDSx\Ldap\Entry\Entry;

/**
 * Drops the given attributes from a pre-image before an audit sink writes it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AuditRedaction
{
    /**
     * @var list<string> excluded attribute names, lower-cased for case-insensitive matching
     */
    private array $excluded;

    /**
     * @param list<string> $attributes
     */
    public function __construct(array $attributes = [])
    {
        $this->excluded = array_values(array_map(
            strtolower(...),
            $attributes,
        ));
    }

    /**
     * The entry's attributes as a map, with excluded attributes removed, whatever options they carry.
     *
     * @return array<string, list<string>>
     */
    public function apply(Entry $entry): array
    {
        $attributes = [];

        foreach ($entry->getAttributes() as $attribute) {
            if (in_array(strtolower($attribute->getName()), $this->excluded, true)) {
                continue;
            }

            $attributes[$attribute->getDescription()] = array_values($attribute->getValues());
        }

        return $attributes;
    }
}
