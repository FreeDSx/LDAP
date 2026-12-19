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

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ListColumns;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;

use function sprintf;

/**
 * The SQL-side view of a list request: its scope, the translated filter, and the rows to read.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ListQuerySpec
{
    /**
     * @param list<SortKeySpec> $sortKeys
     * @param ?int $limit Rows the query may return, or null for no bound.
     * @param ?NamingContextScope $namingContext The context the base sits in, which a scoped search prunes to, or null to span all.
     *
     * @throws RuntimeException when the filter was translated for a naming context other than the one the list prunes to
     */
    public function __construct(
        public ListScope $scope,
        public ?SqlFilterResult $filter,
        public ?int $limit,
        public array $sortKeys = [],
        public ?PageCursor $after = null,
        public bool $withChildFlag = false,
        public ?NamingContextScope $namingContext = null,
    ) {
        $this->refuseFilterForAnotherContext();
    }

    /**
     * @param list<SortKeySpec> $sortKeys
     */
    public static function fromOptions(
        StorageListOptions $options,
        ?SqlFilterResult $filter,
        ?int $limit,
        array $sortKeys,
        ?NamingContextScope $namingContext = null,
    ): self {
        return new self(
            scope: $options->scope,
            filter: $filter,
            limit: $limit,
            sortKeys: $sortKeys,
            after: $options->bounds->resumeAfter(),
            withChildFlag: $options->projection->withHasSubordinates,
            namingContext: $namingContext,
        );
    }

    /**
     * The key of the naming context the list prunes to, or null when it spans contexts.
     */
    public function namingContextId(): ?int
    {
        return $this->namingContext?->key;
    }

    /**
     * Whether the list is a subtree at its naming context's root, which the context's key alone scopes.
     */
    public function readsWholeContext(): bool
    {
        return $this->scope->subtree
            && $this->namingContext?->wholeContext === true;
    }

    /**
     * The normalized base DN the query scopes on.
     */
    public function base(): string
    {
        return $this->scope->baseDn->normalizedString();
    }

    /**
     * What a query returning the listed entries selects.
     */
    public function entryColumns(): ListColumns
    {
        return ListColumns::forEntries($this->withChildFlag);
    }

    /**
     * The same spec seeking past $after, for the next batch of a walk.
     */
    public function resumingAfter(
        PageCursor $after,
        ?int $limit = null,
    ): self {
        return new self(
            scope: $this->scope,
            filter: $this->filter,
            limit: $limit ?? $this->limit,
            sortKeys: $this->sortKeys,
            after: $after,
            withChildFlag: $this->withChildFlag,
            namingContext: $this->namingContext,
        );
    }

    /**
     * A list reaching past the context its filter reads within would silently lose entries.
     *
     * @throws RuntimeException when the filter was translated for a naming context the list does not prune to
     */
    private function refuseFilterForAnotherContext(): void
    {
        $translatedFor = $this->filter?->namingContextId;
        $namingContextId = $this->namingContextId();

        if ($translatedFor === null) {
            return;
        }

        // Only a subtree below a base prunes to its context; a one-level or root list reads across contexts.
        if ($namingContextId === null || !$this->scope->subtree || $this->base() === '') {
            throw new RuntimeException(sprintf(
                'A filter translated for naming context %d cannot list across naming contexts.',
                $translatedFor,
            ));
        }

        if ($translatedFor !== $namingContextId) {
            throw new RuntimeException(sprintf(
                'A filter translated for naming context %d cannot list within naming context %d.',
                $translatedFor,
                $namingContextId,
            ));
        }
    }
}
