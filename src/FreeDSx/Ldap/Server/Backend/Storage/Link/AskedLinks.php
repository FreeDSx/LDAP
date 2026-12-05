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

namespace FreeDSx\Ldap\Server\Backend\Storage\Link;

/**
 * Values asked about an entry's links, each resolved once to the link it names.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AskedLinks
{
    /**
     * @param array<string, string> $values Each value as it was asked for, by the identity of the link it names.
     * @param array<string, true> $names The canonical DN of every entry the values name.
     */
    public function __construct(
        public array $values = [],
        public array $names = [],
    ) {}
}
