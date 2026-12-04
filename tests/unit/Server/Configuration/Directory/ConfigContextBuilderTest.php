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

        self::assertCount(
            2,
            $entries,
        );
        self::assertSame(
            'cn=config',
            $entries[0]->getDn()->toString(),
        );
        self::assertSame(
            'cn=server,cn=config',
            $entries[1]->getDn()->toString(),
        );
    }

    public function test_every_entry_is_typed_and_carries_an_entry_uuid(): void
    {
        foreach ($this->subject->build() as $entry) {
            self::assertSame(
                ['top', 'freeDSxServerConfig'],
                $entry->get('objectClass')?->getValues(),
            );
            self::assertNotNull($entry->getUuid());
        }
    }

    public function test_each_entry_keeps_a_stable_uuid_across_builds(): void
    {
        $first = $this->subject->build();
        $second = $this->subject->build();

        self::assertSame(
            $first[0]->getUuid(),
            $second[0]->getUuid(),
        );
        self::assertSame(
            $first[1]->getUuid(),
            $second[1]->getUuid(),
        );
        self::assertNotSame(
            $first[0]->getUuid(),
            $first[1]->getUuid(),
        );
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
