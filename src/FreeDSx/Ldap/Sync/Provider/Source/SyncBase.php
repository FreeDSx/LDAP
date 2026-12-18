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

namespace FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;

/**
 * The base of a sync as the client named it, and the entry it named when the sync started.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncBase
{
    private function __construct(
        public Dn $requested,
        public bool $dereferences,
        private ?string $entryUuid,
        private ?string $normalizedDn,
    ) {}

    /**
     * The root, which names no entry that could change.
     */
    public static function root(): self
    {
        return new self(
            new Dn(''),
            false,
            null,
            null,
        );
    }

    public static function anchoredAt(
        Dn $requested,
        bool $dereferences,
        Entry $entry,
    ): self {
        return new self(
            $requested,
            $dereferences,
            $entry->getUuid(),
            $entry->getDn()->normalizedString(),
        );
    }

    public function isAnchored(): bool
    {
        return $this->normalizedDn !== null;
    }

    /**
     * Whether the entry is the one the base named when the sync started, under the same name.
     */
    public function isHeldBy(Entry $entry): bool
    {
        return $entry->getUuid() === $this->entryUuid
            && $entry->getDn()->normalizedString() === $this->normalizedDn;
    }
}
