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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Whether an identity may name an entry in a link, by the same gate that keeps the entry out of its searches.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LinkTargetVisibility
{
    public function __construct(
        private AccessControlInterface $accessControl,
        private LinkedAttributes $linked,
        private AttributeTypeSpelling $spelling,
    ) {}

    public function isVisible(
        TokenInterface $token,
        string $name,
        string $value,
    ): bool {
        $target = $this->linked->targetOf(
            $name,
            $value,
        );

        // The gate decides on the name alone, which judges a missing entry the same as a stored one without reading it.
        return $this->accessControl->isEntryVisible(
            $token,
            new Entry($this->spelling->dn(new Dn($target->name))),
        );
    }
}
