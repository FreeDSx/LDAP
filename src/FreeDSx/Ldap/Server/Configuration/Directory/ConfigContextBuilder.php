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
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;

/**
 * Projects the server's configuration into the entries that make up its cn=config tree.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ConfigContextBuilder
{
    private const OBJECT_CLASS = 'freeDSxServerConfig';

    private const VENDOR_NAME_ATTRIBUTE = 'freeDSxVendorName';

    /**
     * Fixed so each configuration entry keeps one identity across restarts; the tree is a known, static pair.
     */
    private const UUID_CONFIG = 'f5ddc0f1-0000-4000-8000-000000000001';

    private const UUID_SERVER = 'f5ddc0f1-0000-4000-8000-000000000002';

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
                    AttributeTypeOid::NAME_ENTRY_UUID => [self::UUID_CONFIG],
                ],
            ),
            Entry::fromArray(
                'cn=server,' . NamingContextRegistry::CONFIG_SUFFIX,
                [
                    'objectClass' => [ObjectClassOid::NAME_TOP, self::OBJECT_CLASS],
                    'cn' => ['server'],
                    self::VENDOR_NAME_ATTRIBUTE => [$this->options->getDseVendorName()],
                    AttributeTypeOid::NAME_ENTRY_UUID => [self::UUID_SERVER],
                ],
            ),
        ];
    }
}
