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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\LeafRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDirection;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

/**
 * Translates presence and equality filters on linked attributes and back-links against `entry_attribute_links`.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class LinkedFilterTranslator
{
    public function __construct(private LinkedAttributes $linked) {}

    /**
     * Translates a presence check when the description targets a linked attribute or back-link.
     */
    public function translatePresent(ValidatedAttribute $attribute): ?SqlFilterResult
    {
        $parsed = new Attribute($attribute->raw);

        if ($this->linked->links($parsed)) {
            return $this->result(
                $attribute->name,
                null,
                [],
            );
        }
        $reversed = $this->reversedBy($parsed);

        if ($reversed === null) {
            return null;
        }

        return $this->result(
            $reversed,
            null,
            [],
            LinkDirection::Backward,
        );
    }

    /**
     * Translates an equality check when the description targets a linked attribute or back-link.
     */
    public function translateEquality(
        ValidatedAttribute $attribute,
        string $value,
    ): ?SqlFilterResult {
        $parsed = new Attribute($attribute->raw);

        if ($this->linked->links($parsed)) {
            return $this->equality(
                $attribute->name,
                $value,
            );
        }
        $reversed = $this->reversedBy($parsed);

        if ($reversed === null) {
            return null;
        }

        return $this->equality(
            $reversed,
            $value,
            LinkDirection::Backward,
        );
    }

    private function reversedBy(Attribute $attribute): ?string
    {
        return $this->linked->isBacklink($attribute)
            ? $this->linked->linkedBy($attribute->getName())
            : null;
    }

    private function equality(
        string $attribute,
        string $value,
        LinkDirection $direction = LinkDirection::Forward,
    ): SqlFilterResult {
        $alias = $direction === LinkDirection::Forward
            ? 't'
            : 'o';

        if ($direction === LinkDirection::Backward || !$this->linked->carriesUid($attribute)) {
            return $this->result(
                $attribute,
                "$alias.lc_dn = ?",
                [Dn::normalized($value)],
                $direction,
            );
        }

        // RFC 4517 4.2.34: the uid must be absent from both sides or equal in both.
        $target = $this->linked->targetOf(
            $attribute,
            $value,
        );

        return $this->result(
            $attribute,
            't.lc_dn = ? AND l.target_uid = ?',
            [
                $target->lcDn,
                $target->uid,
            ],
        );
    }

    /**
     * @param list<string> $params
     */
    private function result(
        string $attribute,
        ?string $target,
        array $params,
        LinkDirection $direction = LinkDirection::Forward,
    ): SqlFilterResult {
        [$selected, $joined, $alias] = match ($direction) {
            LinkDirection::Forward => ['l.owner_entry_id', 'l.target_entry_id', 't'],
            LinkDirection::Backward => ['l.target_entry_id', 'l.owner_entry_id', 'o'],
        };
        $join = $target === null
            ? ''
            : "JOIN entries $alias ON $alias.entry_id = $joined";
        $match = $target === null
            ? ''
            : " AND $target";

        // Only an asserted value is cheap to count because no index leads with the attribute.
        $shape = $target === null
            ? FilterShape::opaque()
            : FilterShape::counted(new LeafRows(
                "SELECT 1 FROM entry_attribute_links l $join WHERE l.attr_name_lower = '$attribute'$match",
                $params,
            ));

        return new SqlFilterResult(
            <<<SQL
                entry_id IN (
                    SELECT $selected
                    FROM entry_attribute_links l
                    $join
                    WHERE l.attr_name_lower = '$attribute'$match)
                SQL,
            $params,
            shape: $shape,
            correlatedSql: <<<SQL
                EXISTS (
                    SELECT 1
                    FROM entry_attribute_links l
                    $join
                    WHERE $selected = entries.entry_id
                      AND l.attr_name_lower = '$attribute'$match)
                SQL,
        );
    }
}
