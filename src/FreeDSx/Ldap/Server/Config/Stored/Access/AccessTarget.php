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

namespace FreeDSx\Ldap\Server\Config\Stored\Access;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * The entries a stored access rule covers.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AccessTarget
{
    private function __construct(
        private string $dn = '',
        private bool $isSubtree = false,
    ) {}

    public static function everyEntry(): self
    {
        return new self();
    }

    /**
     * @throws InvalidArgumentException when the DN is invalid, empty, or within cn=config or cn=shared
     */
    public static function entry(string $dn): self
    {
        self::assertMayBeCovered($dn);

        return new self($dn);
    }

    /**
     * The entry and everything beneath it.
     *
     * @throws InvalidArgumentException when the DN is invalid, empty, or within cn=config or cn=shared
     */
    public static function subtree(string $dn): self
    {
        self::assertMayBeCovered($dn);

        return new self(
            $dn,
            isSubtree: true,
        );
    }

    /**
     * The DN it names or an empty string.
     *
     * @internal
     */
    public function getDn(): string
    {
        return $this->dn;
    }

    /**
     * @internal
     */
    public function isEveryEntry(): bool
    {
        return $this->dn === '';
    }

    /**
     * @internal
     */
    public function isSubtree(): bool
    {
        return $this->isSubtree;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function assertMayBeCovered(string $dn): void
    {
        if (ConfigDn::isOutside($dn)) {
            return;
        }

        throw new InvalidArgumentException(
            'An entry or subtree a rule covers must be the DN of an entry outside cn=config and cn=shared.',
        );
    }
}
