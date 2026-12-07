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
     * @param ?int $namingContextId The context the base sits in, which a scoped search prunes to, or null to span contexts.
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
        public ?int $namingContextId = null,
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
        ?int $namingContextId = null,
    ): self {
        return new self(
            scope: $options->scope,
            filter: $filter,
            limit: $limit,
            sortKeys: $sortKeys,
            after: $options->bounds->resumeAfter(),
            withChildFlag: $options->projection->withHasSubordinates,
            namingContextId: $namingContextId,
        );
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
    public function resumingAfter(PageCursor $after): self
    {
        return new self(
            scope: $this->scope,
            filter: $this->filter,
            limit: $this->limit,
            sortKeys: $this->sortKeys,
            after: $after,
            withChildFlag: $this->withChildFlag,
            namingContextId: $this->namingContextId,
        );
    }

    /**
     * A list reaching past the context its filter's value sets read would silently lose entries.
     *
     * @throws RuntimeException when the filter was translated for a naming context the list does not prune to
     */
    private function refuseFilterForAnotherContext(): void
    {
        $translatedFor = $this->filter?->namingContextId;

        if ($translatedFor === null) {
            return;
        }

        // Only a subtree below a base prunes to its context; a one-level or root list reads across contexts.
        if ($this->namingContextId === null || !$this->scope->subtree || $this->base() === '') {
            throw new RuntimeException(sprintf(
                'A filter translated for naming context %d cannot list across naming contexts.',
                $translatedFor,
            ));
        }

        if ($translatedFor !== $this->namingContextId) {
            throw new RuntimeException(sprintf(
                'A filter translated for naming context %d cannot list within naming context %d.',
                $translatedFor,
                $this->namingContextId,
            ));
        }
    }
}
