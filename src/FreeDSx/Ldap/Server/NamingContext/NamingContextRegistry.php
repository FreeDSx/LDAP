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

/**
 * Declares the naming contexts the server owns, so they can be reserved, protected, and hidden from clients.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NamingContextRegistry
{
    /**
     * The suffix of the server's own configuration tree.
     */
    public const CONFIG_SUFFIX = 'cn=config';

    /**
     * @param list<NamingContext> $serverInternal
     */
    public function __construct(private array $serverInternal) {}

    /**
     * The contexts a default server owns: the configuration tree today.
     */
    public static function forServerDefaults(): self
    {
        return new self([
            new NamingContext(
                new Dn(self::CONFIG_SUFFIX),
                NamingContextKind::ServerConfig,
            ),
        ]);
    }

    /**
     * @return list<NamingContext>
     */
    public function serverInternal(): array
    {
        return $this->serverInternal;
    }

    /**
     * @return list<Dn>
     */
    public function serverInternalSuffixes(): array
    {
        return array_map(
            static fn(NamingContext $context): Dn => $context->suffix(),
            $this->serverInternal,
        );
    }

    /**
     * Whether the DN names a server-internal context's root exactly.
     */
    public function isServerInternalRoot(Dn $dn): bool
    {
        foreach ($this->serverInternal as $context) {
            if ($context->isRoot($dn)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the DN is the root of, or an entry within, a server-internal context.
     */
    public function isWithinServerInternal(Dn $dn): bool
    {
        foreach ($this->serverInternal as $context) {
            if ($context->contains($dn)) {
                return true;
            }
        }

        return false;
    }
}
