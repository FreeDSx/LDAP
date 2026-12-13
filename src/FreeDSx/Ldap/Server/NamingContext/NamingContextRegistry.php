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

namespace FreeDSx\Ldap\Server\NamingContext;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

use function array_filter;
use function array_map;
use function array_values;

/**
 * Declares the naming contexts the server holds: where entries are placed, and which it reserves for itself.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NamingContextRegistry
{
    /**
     * @param list<NamingContext> $contexts No suffix may contain another.
     */
    public function __construct(private array $contexts) {}

    /**
     * The server's own configuration and the one every node shares, beside the user data contexts it declares.
     *
     * @param list<Dn> $userSuffixes
     */
    public static function forServer(array $userSuffixes = []): self
    {
        return new self([
            new NamingContext(
                ConfigDn::Root->dn(),
                NamingContextKind::ServerConfig,
            ),
            new NamingContext(
                ConfigDn::Shared->dn(),
                NamingContextKind::ServerShared,
            ),
            ...array_map(
                static fn(Dn $suffix): NamingContext => new NamingContext(
                    $suffix,
                    NamingContextKind::UserData,
                ),
                $userSuffixes,
            ),
        ]);
    }

    /**
     * @return list<NamingContext>
     */
    public function all(): array
    {
        return $this->contexts;
    }

    /**
     * @return list<NamingContext>
     */
    public function serverInternal(): array
    {
        return array_values(array_filter(
            $this->contexts,
            static fn(NamingContext $context): bool => $context->kind()->isServerInternal(),
        ));
    }

    /**
     * @return list<Dn>
     */
    public function serverInternalSuffixes(): array
    {
        return array_map(
            static fn(NamingContext $context): Dn => $context->suffix(),
            $this->serverInternal(),
        );
    }

    /**
     * The server-internal suffixes strictly below the base, which a read spanning them (e.g. from the root) skips.
     *
     * @return list<Dn>
     */
    public function serverInternalBelow(Dn $baseDn): array
    {
        return array_values(array_filter(
            $this->serverInternalSuffixes(),
            static fn(Dn $suffix): bool => $suffix->isDescendantOf($baseDn) && !$suffix->equals($baseDn),
        ));
    }

    /**
     * The suffixes of the contexts holding user data.
     *
     * @return list<Dn>
     */
    public function userSuffixes(): array
    {
        $suffixes = [];

        foreach ($this->contexts as $context) {
            if (!$context->kind()->isServerInternal()) {
                $suffixes[] = $context->suffix();
            }
        }

        return $suffixes;
    }

    /**
     * The context holding the DN, or null when the server holds none that could.
     */
    public function contextOf(Dn $dn): ?NamingContext
    {
        foreach ($this->contexts as $context) {
            if ($context->contains($dn)) {
                return $context;
            }
        }

        return null;
    }

    /**
     * Whether the DN names a context's root exactly.
     */
    public function isRoot(Dn $dn): bool
    {
        return $this->contextOf($dn)?->isRoot($dn) === true;
    }

    /**
     * Whether the DN is the root of, or an entry within, a server-internal context.
     */
    public function isWithinServerInternal(Dn $dn): bool
    {
        return $this->contextOf($dn)?->kind()->isServerInternal() === true;
    }
}
