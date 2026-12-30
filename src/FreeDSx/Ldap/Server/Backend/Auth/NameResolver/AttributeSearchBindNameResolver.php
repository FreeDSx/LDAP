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

namespace FreeDSx\Ldap\Server\Backend\Auth\NameResolver;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AmbiguousBindNameException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;

/**
 * Resolves a bind name by searching for an entry where a given attribute equals the identity.
 *
 * Returns null when no entry matches. Throws when more than one entry matches to prevent
 * ambiguous identity resolution (RFC 4513 §5.1.3 implies a 1-to-1 mapping).
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class AttributeSearchBindNameResolver implements BindNameResolverInterface
{
    public function __construct(
        private readonly string $baseDn = '',
        private readonly string $attribute = 'uid',
    ) {}

    /**
     * The attribute a bind name is matched against.
     */
    public function attribute(): string
    {
        return $this->attribute;
    }

    /**
     * The same search with the types it names spelled the way storage knows them.
     */
    public function spelledBy(AttributeTypeSpelling $spelling): self
    {
        return new self(
            $spelling->dn(new Dn($this->baseDn))->toString(),
            $spelling->description($this->attribute),
        );
    }

    /**
     * {@inheritDoc}
     *
     * @throws AmbiguousBindNameException if more than one entry matches the identity.
     */
    public function resolve(
        string $name,
        ReadBackendInterface $backend,
    ): ?Entry {
        $search = new MatchingEntrySearch(
            $backend,
            $this->baseDn,
        );
        $entries = $search->matching(Filters::equal(
            $this->attribute,
            $name,
        ));

        if (count($entries) > 1) {
            throw new AmbiguousBindNameException($this->attribute);
        }

        return $entries[0] ?? null;
    }
}
