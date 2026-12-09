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
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;

use function strlen;

/**
 * Default resolver: treats the bind name as a DN and delegates to ReadBackendInterface::get().
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class DnBindNameResolver implements BindNameResolverInterface
{
    public function __construct(
        private AttributeTypeSpelling $spelling,
    ) {}

    public function resolve(
        string $name,
        ReadBackendInterface $backend,
    ): ?Entry {
        if (strlen($name) > Dn::MAX_LENGTH) {
            return null;
        }

        return $backend->get($this->spelling->dn(new Dn($name)));
    }
}
