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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ConfigContextBuilderTest extends TestCase
{
    private ConfigContextBuilder $subject;

    protected function setUp(): void
    {
        $this->subject = new ConfigContextBuilder(
            TestServerOptions::defaults()->setDseVendorName('Acme'),
        );
    }

    public function test_it_builds_the_configuration_root_before_the_entries_beneath_it(): void
    {
        $entries = $this->subject->build();

        self::assertSame(
            [
                'cn=config',
                'cn=server,cn=config',
                'cn=password policies,cn=config',
            ],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $entries,
            ),
        );
    }

    public function test_every_entry_is_typed_and_left_for_the_server_to_give_a_uuid(): void
    {
        foreach ($this->subject->build() as $entry) {
            self::assertSame(
                [['top', 'freeDSxServerConfig'], null],
                [$entry->get('objectClass')?->getValues(), $entry->getUuid()],
            );
        }
    }

    public function test_the_server_entry_projects_the_configured_vendor_name(): void
    {
        $entries = $this->subject->build();

        self::assertSame(
            'Acme',
            $entries[1]->get('freeDSxVendorName')?->firstValue(),
        );
    }
}
