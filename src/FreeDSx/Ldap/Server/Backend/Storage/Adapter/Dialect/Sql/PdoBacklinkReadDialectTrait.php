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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\LinkKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\InvalidAttributeException;

use function implode;
use function sprintf;

/**
 * Cross-platform back-link read SQL shared by every {@see PdoBacklinkReadDialectInterface} implementation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoBacklinkReadDialectTrait
{
    public function queryBacklinksFor(
        array $names,
        LinkKeys $targets,
    ): string {
        $named = $this->namedAttributes($names);
        $covered = $targets->condition('l.target_entry_id');

        // An owner naming the target under several descriptions of the attribute is listed once.
        return <<<SQL
            SELECT DISTINCT l.target_entry_id AS key_entry_id, l.attr_name_lower, l.owner_entry_id, e.dn
            FROM entry_attribute_links l
            JOIN entries e ON e.entry_id = l.owner_entry_id
            WHERE $covered
              AND l.attr_name_lower IN ($named)
              AND l.backlinked = 1
            ORDER BY l.target_entry_id, l.attr_name_lower, l.owner_entry_id
        SQL;
    }

    public function queryBacklinksForUpTo(
        array $names,
        LinkKeys $targets,
    ): string {
        return $this->queryBacklinksFor(
            $names,
            $targets,
        ) . ' LIMIT ?';
    }

    public function queryOversizedBacklinks(
        array $names,
        LinkKeys $targets,
    ): string {
        $named = $this->namedAttributes($names);
        $covered = $targets->condition('target_entry_id');

        return <<<SQL
            SELECT target_entry_id AS key_entry_id, attr_name_lower
            FROM entry_attribute_links
            WHERE $covered
              AND attr_name_lower IN ($named)
              AND backlinked = 1
            GROUP BY target_entry_id, attr_name_lower
            HAVING COUNT(DISTINCT owner_entry_id) > ?
        SQL;
    }

    public function queryBacklinksForExcept(
        array $names,
        LinkKeys $targets,
    ): string {
        $named = $this->namedAttributes($names);
        $covered = $targets->condition('l.target_entry_id');
        $oversized = $this->queryOversizedBacklinks(
            $names,
            $targets,
        );

        return <<<SQL
            SELECT DISTINCT l.target_entry_id AS key_entry_id, l.attr_name_lower, l.owner_entry_id, e.dn
            FROM entry_attribute_links l
            JOIN entries e ON e.entry_id = l.owner_entry_id
            LEFT JOIN ($oversized) o
              ON o.key_entry_id = l.target_entry_id
              AND o.attr_name_lower = l.attr_name_lower
            WHERE $covered
              AND l.attr_name_lower IN ($named)
              AND l.backlinked = 1
              AND o.key_entry_id IS NULL
            ORDER BY l.target_entry_id, l.attr_name_lower, l.owner_entry_id
        SQL;
    }

    public function queryBacklinksForAttribute(): string
    {
        return <<<SQL
            SELECT DISTINCT l.target_entry_id AS key_entry_id, l.attr_name_lower, l.owner_entry_id, e.dn
            FROM entry_attribute_links l
            JOIN entries e ON e.entry_id = l.owner_entry_id
            WHERE l.target_entry_id = ? AND l.attr_name_lower = ? AND l.backlinked = 1
            ORDER BY l.owner_entry_id
            LIMIT ?
        SQL;
    }

    public function queryBacklinksForAttributeFrom(): string
    {
        return $this->queryBacklinksForAttribute() . ' OFFSET ?';
    }

    public function queryHeldBacklinkValues(int $count): string
    {
        $markers = SqlFilterUtility::markers($count);

        return <<<SQL
            SELECT o.lc_dn
            FROM entry_attribute_links l
            JOIN entries t ON t.entry_id = l.target_entry_id
            JOIN entries o ON o.entry_id = l.owner_entry_id
            WHERE t.lc_dn = ? AND l.attr_name_lower = ? AND l.backlinked = 1 AND o.lc_dn IN ($markers)
        SQL;
    }

    public function queryBacklinkValues(): string
    {
        return <<<SQL
            SELECT o.dn
            FROM entry_attribute_links l
            JOIN entries t ON t.entry_id = l.target_entry_id
            JOIN entries o ON o.entry_id = l.owner_entry_id
            WHERE t.lc_dn = ? AND l.attr_name_lower = ? AND l.backlinked = 1
        SQL;
    }

    public function queryAnyBacklinkValue(): string
    {
        return $this->queryBacklinkValues() . ' LIMIT 1';
    }

    /**
     * @param list<string> $names
     *
     * @throws InvalidAttributeException
     */
    private function namedAttributes(array $names): string
    {
        $quoted = [];

        foreach ($names as $name) {
            if (!Attribute::isValidDescription($name)) {
                throw new InvalidAttributeException(sprintf(
                    'Attribute description "%s" is not a valid RFC 4512 attribute description.',
                    $name,
                ));
            }
            $quoted[] = sprintf(
                "'%s'",
                Attribute::normalizeName($name),
            );
        }

        return implode(', ', $quoted);
    }
}
