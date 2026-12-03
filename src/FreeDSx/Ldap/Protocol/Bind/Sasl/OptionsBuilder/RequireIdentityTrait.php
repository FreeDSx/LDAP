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

namespace FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;

/**
 * Shared logic for resolving and storing a SASL identity within a mechanism options builder.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait RequireIdentityTrait
{
    private ?Dn $resolvedDn = null;

    private bool $lacksSecret = false;

    public function getResolvedDn(): ?Dn
    {
        return $this->resolvedDn;
    }

    public function getUsername(): ?string
    {
        return null;
    }

    public function lacksSecret(): bool
    {
        return $this->lacksSecret;
    }

    /**
     * Stores the identity's resolved DN as the one the bind acts as, and returns the identity.
     */
    private function requireIdentity(SaslIdentity $identity): SaslIdentity
    {
        $this->resolvedDn = $identity->resolvedDn;

        return $identity;
    }
}
