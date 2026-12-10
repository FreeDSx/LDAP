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

namespace FreeDSx\Ldap\Server\Backend\Write\Replay;

use FreeDSx\Ldap\Ldif\Url\LdifUrlResolverInterface;
use FreeDSx\Ldap\Ldif\Url\RefusingUrlResolver;

/**
 * Options for {@see \FreeDSx\Ldap\LdapServer::applyChanges()}.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ReplayOptions
{
    public function __construct(
        private LdifUrlResolverInterface $urlResolver = new RefusingUrlResolver(),
        private bool $ignoreStoredSettings = false,
    ) {}

    public function getUrlResolver(): LdifUrlResolverInterface
    {
        return $this->urlResolver;
    }

    /**
     * Enables RFC 2849 URL values, which let the LDIF name content the server then reads on its behalf.
     */
    public function setUrlResolver(LdifUrlResolverInterface $urlResolver): self
    {
        $this->urlResolver = $urlResolver;

        return $this;
    }

    public function isIgnoreStoredSettings(): bool
    {
        return $this->ignoreStoredSettings;
    }

    /**
     * Replays under the configured options alone, for repairing a stored setting the server cannot read.
     */
    public function setIgnoreStoredSettings(bool $ignoreStoredSettings): self
    {
        $this->ignoreStoredSettings = $ignoreStoredSettings;

        return $this;
    }
}
