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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryListDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;

use function implode;

/**
 * Builds the scope and visibility conditions for entries and their indexed values.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ListScopeConditions
{
    public function __construct(
        private PdoEntryListDialectInterface $dialect,
    ) {}

    public function forEntry(ListQuerySpec $spec): SqlQuery
    {
        if (!$spec->scope->subtree) {
            return new SqlQuery(
                $this->dialect->dnIs('lc_parent_dn'),
                [$spec->base()],
            );
        }
        if ($spec->base() === '') {
            return new SqlQuery('');
        }

        return $spec->readsWholeContext()
            ? $this->namingContext($spec)
            : $this->subtree($spec);
    }

    public function forCandidate(ListQuerySpec $spec): SqlQuery
    {
        if ($spec->base() === '') {
            return $this->excludedSuffixes(
                $spec,
                'scope.lc_dn',
            );
        }

        // The value index already restricts the candidates to the naming context.
        return $spec->readsWholeContext()
            ? new SqlQuery('')
            : $this->subtree(
                $spec,
                'scope.',
            );
    }

    public function subentries(
        ListQuerySpec $spec,
        string $keyColumn = 'entry_id',
    ): ?string {
        $visibility = $spec->scope->subentries;
        if ($visibility === SubentryVisibility::All) {
            return null;
        }

        return $this->dialect->querySubentryCondition(
            $keyColumn,
            $visibility === SubentryVisibility::Hide,
        );
    }

    public function excludedSuffixes(
        ListQuerySpec $spec,
        string $dnColumn = 'lc_dn',
    ): SqlQuery {
        $conditions = [];
        $params = [];
        foreach ($spec->scope->excludedSuffixes as $suffix) {
            $normalized = $suffix->normalizedString();
            $conditions[] = "$dnColumn <> ? AND $dnColumn NOT LIKE ? ESCAPE '!'";
            $params[] = $normalized;
            $params[] = DescendantScope::DnSuffix->bindingFor($normalized);
        }

        return new SqlQuery(
            implode(' AND ', $conditions),
            $params,
        );
    }

    public function namingContext(
        ListQuerySpec $spec,
        string $column = 'naming_context_id',
    ): SqlQuery {
        $id = $spec->namingContextId();

        return $id === null
            ? new SqlQuery('')
            : new SqlQuery(
                "$column = ?",
                [$id],
            );
    }

    private function subtree(
        ListQuerySpec $spec,
        string $prefix = '',
    ): SqlQuery {
        $context = $this->namingContext(
            $spec,
            $prefix . 'naming_context_id',
        );
        $dn = $prefix . 'lc_dn';
        $base = $spec->base();
        $suffix = "($dn = ? OR $dn LIKE ? ESCAPE '!')";

        return new SqlQuery(
            $context->sql === ''
                ? $suffix
                : "$suffix AND $context->sql",
            [
                $base,
                DescendantScope::DnSuffix->bindingFor($base),
                ...$context->params,
            ],
        );
    }
}
