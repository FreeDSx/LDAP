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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\NoStatementPause;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\StatementPauseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\LeafRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDescription;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDirection;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

use function count;

/**
 * Translates presence and equality filters on linked attributes and back-links against `entry_attribute_links`.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class LinkedFilterTranslator
{
    public function __construct(
        private LinkedAttributes $linked,
        private AttributeIndexForms $indexForms,
        private StatementPauseInterface $pause = new NoStatementPause(),
    ) {}

    /**
     * Translates presence checks for any forward-linked or back-link targets.
     *
     * @return list<SqlFilterResult>
     */
    public function translatePresent(AttributeTargets $targets): array
    {
        $arms = [];

        if ($targets->forward !== []) {
            $arms[] = $this->result(
                $targets->forward,
                $this->optionPatternsOf($targets),
                null,
                [],
            );
        }

        if ($targets->backward !== []) {
            $arms[] = $this->result(
                $targets->backward,
                [],
                null,
                [],
                LinkDirection::Backward,
            );
        }

        return $arms;
    }

    /**
     * Translates equality checks for any forward-linked or back-link targets, or null when link semantics differ.
     *
     * @return list<SqlFilterResult>|null
     */
    public function translateEquality(
        AttributeTargets $targets,
        string $value,
    ): ?array {
        $canLinkForward = $targets->forward === [] || $this->canUseForwardLinks(
            $targets->attribute->raw,
            $targets->forward,
        );

        if (!$canLinkForward) {
            return null;
        }
        $canLinkBackward = $targets->backward === [] || $this->indexForms->matchesByLink(
            $targets->attribute->raw,
            false,
        );

        if (!$canLinkBackward) {
            return null;
        }
        $arms = [];

        if ($targets->forward !== []) {
            $arms[] = $this->equality(
                $targets->forward,
                $this->optionPatternsOf($targets),
                $value,
            );
        }

        if ($targets->backward !== []) {
            $arms[] = $this->equality(
                $targets->backward,
                [],
                $value,
                LinkDirection::Backward,
            );
        }

        return $arms;
    }

    /**
     * A stored description answers for the asserted one when it holds every asserted option, in any order.
     *
     * @return list<string>
     */
    private function optionPatternsOf(AttributeTargets $targets): array
    {
        return $targets->attribute->hasOption
            ? LinkDescription::optionPatterns($targets->attribute->raw)
            : [];
    }

    /**
     * @param non-empty-list<string> $forward
     */
    private function canUseForwardLinks(
        string $rawAttribute,
        array $forward,
    ): bool {
        $expected = $this->linked->carriesUid($forward[0]);
        $matchesByLink = $this->indexForms->matchesByLink(
            $rawAttribute,
            $expected,
        );

        if (!$matchesByLink) {
            return false;
        }

        foreach ($forward as $attribute) {
            if ($this->linked->carriesUid($attribute) !== $expected) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param non-empty-list<string> $attributes
     * @param list<string> $optionPatterns
     */
    private function equality(
        array $attributes,
        array $optionPatterns,
        string $value,
        LinkDirection $direction = LinkDirection::Forward,
    ): SqlFilterResult {
        $alias = $direction === LinkDirection::Forward
            ? 't'
            : 'o';

        if ($direction === LinkDirection::Backward || !$this->linked->carriesUid($attributes[0])) {
            return $this->result(
                $attributes,
                $optionPatterns,
                "$alias.lc_dn = ?",
                [Dn::normalized($value)],
                $direction,
            );
        }

        // RFC 4517 4.2.34: the uid must be absent from both sides or equal in both.
        $target = $this->linked->targetOf(
            $attributes[0],
            $value,
        );

        return $this->result(
            $attributes,
            $optionPatterns,
            't.lc_dn = ? AND l.target_uid = ?',
            [
                $target->lcDn,
                $target->uid,
            ],
        );
    }

    /**
     * @param non-empty-list<string> $attributes
     * @param list<string> $optionPatterns
     * @param list<string> $targetParams
     */
    private function result(
        array $attributes,
        array $optionPatterns,
        ?string $target,
        array $targetParams,
        LinkDirection $direction = LinkDirection::Forward,
    ): SqlFilterResult {
        [$selected, $joined, $alias] = match ($direction) {
            LinkDirection::Forward => ['l.owner_entry_id', 'l.target_entry_id', 't'],
            LinkDirection::Backward => ['l.target_entry_id', 'l.owner_entry_id', 'o'],
        };
        $attrCondition = SqlFilterUtility::attributePredicate(
            'l.attr_name_lower',
            $attributes,
        ) . SqlFilterUtility::optionsPredicate(
            'l.attr_options',
            count($optionPatterns),
        );

        if ($direction === LinkDirection::Backward) {
            $attrCondition .= ' AND l.backlinked = 1';
        }
        $params = [
            ...$optionPatterns,
            ...$targetParams,
        ];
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
                "SELECT 1 FROM entry_attribute_links l $join WHERE $attrCondition$match",
                $params,
            ));
        $conditions = $this->pause->before($attrCondition . $match);

        return new SqlFilterResult(
            <<<SQL
                entry_id IN (
                    SELECT $selected
                    FROM entry_attribute_links l
                    $join
                    WHERE $conditions)
                SQL,
            $params,
            shape: $shape,
            correlatedSql: <<<SQL
                EXISTS (
                    SELECT 1
                    FROM entry_attribute_links l
                    $join
                    WHERE $selected = entries.entry_id
                      AND $attrCondition$match)
                SQL,
        );
    }
}
