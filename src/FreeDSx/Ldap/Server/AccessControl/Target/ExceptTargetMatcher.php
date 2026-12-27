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

namespace FreeDSx\Ldap\Server\AccessControl\Target;

use FreeDSx\Ldap\Entry\Dn;

/**
 * Matches any target DN but one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ExceptTargetMatcher implements TargetMatcherInterface
{
    private string $normalizedDn;

    public function __construct(Dn $except)
    {
        $this->normalizedDn = $except->normalizedString();
    }

    public function matches(Dn $dn): bool
    {
        return $dn->normalizedString() !== $this->normalizedDn;
    }

    /**
     * The canonical form of the one DN it does not match.
     */
    public function normalizedDn(): string
    {
        return $this->normalizedDn;
    }
}
