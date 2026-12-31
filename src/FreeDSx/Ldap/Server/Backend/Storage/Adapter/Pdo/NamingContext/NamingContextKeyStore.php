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

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoNamingContextDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

use function count;
use function sprintf;

/**
 * Records a key for each declared naming context and keeps the table free of keys nothing is stored under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NamingContextKeyStore implements NamingContextKeyStoreInterface
{
    public function __construct(
        private PdoConnection $connection,
        private PdoNamingContextDialectInterface $dialect,
        private NamingContextRegistry $registry,
        private NamingContextKeys $keys,
    ) {}

    public function mint(): void
    {
        // Keys read in a transaction that later rolled back may still be held; what is keyed is read afresh.
        $this->keys->forget();

        // Waiting for the write lock of a client's open write would stall a running server.
        if (count($this->keys->declaredKeys()) === count($this->registry->all())) {
            return;
        }

        $this->connection->joinAtomic(function (): void {
            foreach ($this->registry->all() as $context) {
                if ($this->keys->scopeOf($context->suffix()) !== null) {
                    continue;
                }
                $this->connection->execute(
                    $this->dialect->queryInsertNamingContext(),
                    [
                        $context->suffix()->normalize()->toString(),
                        $context->suffix()->toString(),
                    ],
                );
            }
        });
        $this->keys->forget();
    }

    public function assertOnlyDeclaredInUse(): void
    {
        $declared = $this->keys->declaredKeys();
        $suffix = $this->connection
            ->execute(
                $this->dialect->queryUndeclaredInUse(count($declared)),
                $declared,
            )
            ->fetchStringColumn();

        if ($suffix === null) {
            return;
        }

        throw new RuntimeException(sprintf(
            'Entries are stored under the naming context "%s" that is no longer declared. Run reindex to move them '
            . 'into the declared naming contexts; for entries outside them all, dump the contexts to keep and seed '
            . 'them into a new database.',
            $suffix,
        ));
    }

    public function dropUnused(): void
    {
        $declared = $this->keys->declaredKeys();

        $this->connection->joinAtomic(function () use ($declared): void {
            $this->connection->execute(
                $this->dialect->queryDeleteUnused(count($declared)),
                $declared,
            );
        });
        $this->keys->forget();
    }
}
