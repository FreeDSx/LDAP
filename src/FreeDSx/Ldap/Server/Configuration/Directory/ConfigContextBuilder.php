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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;

/**
 * Projects the server's configuration into the cn=config entries it rewrites on every start.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigContextBuilder
{
    public const OBJECT_CLASS = 'freeDSxServerConfig';

    public const PASSWORD_POLICIES_DN = 'cn=password policies,' . NamingContextRegistry::CONFIG_SUFFIX;

    private const VENDOR_NAME_ATTRIBUTE = 'freeDSxVendorName';

    public function __construct(private ServerOptions $options) {}

    /**
     * The configuration entries, ordered parent-first so each exists before the entries beneath it.
     *
     * @return list<Entry>
     */
    public function build(): array
    {
        return [
            Entry::fromArray(
                NamingContextRegistry::CONFIG_SUFFIX,
                [
                    'objectClass' => [ObjectClassOid::NAME_TOP, self::OBJECT_CLASS],
                    'cn' => ['config'],
                ],
            ),
            Entry::fromArray(
                'cn=server,' . NamingContextRegistry::CONFIG_SUFFIX,
                [
                    'objectClass' => [ObjectClassOid::NAME_TOP, self::OBJECT_CLASS],
                    'cn' => ['server'],
                    self::VENDOR_NAME_ATTRIBUTE => [$this->options->getDseVendorName()],
                ],
            ),
            Entry::fromArray(
                self::PASSWORD_POLICIES_DN,
                [
                    'objectClass' => [ObjectClassOid::NAME_TOP, self::OBJECT_CLASS],
                    'cn' => ['password policies'],
                ],
            ),
        ];
    }
}
