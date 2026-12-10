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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoNamingContextDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoColumnCastTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutsideNamingContextException;
use FreeDSx\Ldap\Server\NamingContext\NamingContext;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

use function is_array;
use function sprintf;

/**
 * The key each declared naming context is stored under, read once per process and found from an entry's DN.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class NamingContextKeys
{
    use PdoColumnCastTrait;

    /**
     * Keyed by the normalized suffix, as each context's row is.
     *
     * @var ?array<string, int>
     */
    private ?array $keys = null;

    public function __construct(
        private readonly PdoConnection $connection,
        private readonly PdoNamingContextDialectInterface $dialect,
        private readonly NamingContextRegistry $registry,
        private readonly AttributeTypeSpelling $spelling,
    ) {}

    /**
     * The key of the naming context an entry at the DN is stored under.
     *
     * @throws OutsideNamingContextException when no declared naming context holds the DN
     * @throws RuntimeException when the naming context holding the DN has no key yet
     */
    public function keyOf(Dn $dn): int
    {
        $context = $this->contextOf($dn);

        if ($context === null) {
            throw new OutsideNamingContextException($dn);
        }

        return $this->keyFor($context) ?? throw new RuntimeException(sprintf(
            'The naming context "%s" has no storage key.',
            $context->suffix()->toString(),
        ));
    }

    /**
     * The naming context a search based at the DN is scoped by, or null when no keyed naming context holds it.
     */
    public function scopeOf(Dn $dn): ?NamingContextScope
    {
        $context = $this->contextOf($dn);

        if ($context === null) {
            return null;
        }
        $key = $this->keyFor($context);

        if ($key === null) {
            return null;
        }

        // Compared as written, since a list that keeps its DN scope matches the base as written too.
        return new NamingContextScope(
            $key,
            $context->isRoot($dn),
        );
    }

    /**
     * The keys of every naming context the server declares, leaving out any not keyed yet.
     *
     * @return list<int>
     */
    public function declaredKeys(): array
    {
        $keys = [];

        foreach ($this->registry->all() as $context) {
            $key = $this->keyFor($context);

            if ($key !== null) {
                $keys[] = $key;
            }
        }

        return $keys;
    }

    /**
     * Drops the keys read so far; the next lookup reads them again.
     */
    public function forget(): void
    {
        $this->keys = null;
    }

    private function contextOf(Dn $dn): ?NamingContext
    {
        // A DN stored as its writer spelled it, with an alias or OID, matches once spelled in the primary names.
        return $this->registry->contextOf($dn)
            ?? $this->registry->contextOf($this->spelling->dn($dn));
    }

    private function keyFor(NamingContext $context): ?int
    {
        $suffix = $context->suffix()->normalize()->toString();

        if ($this->keys === null) {
            $this->keys = $this->read();

            return $this->keys[$suffix] ?? null;
        }

        // Another process may have keyed the context after these keys were read.
        return $this->keys[$suffix]
            ?? ($this->keys = $this->read())[$suffix]
            ?? null;
    }

    /**
     * @return array<string, int>
     */
    private function read(): array
    {
        $keys = [];

        foreach ($this->connection->execute($this->dialect->queryNamingContextKeys())->rows() as $row) {
            if (!is_array($row)) {
                continue;
            }
            $keys[$this->stringColumn($row['lc_suffix'] ?? null)] = $this->intColumn($row['naming_context_id'] ?? null);
        }

        return $keys;
    }
}
