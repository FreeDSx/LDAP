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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextInitializer;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class ConfigContextInitializerTest extends TestCase
{
    private InMemoryStorage $storage;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
    }

    public function test_the_entries_projected_from_the_configuration_are_rewritten_on_every_start(): void
    {
        $this->start(TestServerOptions::defaults()->setDseVendorName('Acme'));
        $this->start(TestServerOptions::defaults()->setDseVendorName('Other'));

        self::assertSame(
            'Other',
            $this->storage->find((new Dn('cn=server,cn=config'))->normalize())
                ?->get('freeDSxVendorName')
                ?->firstValue(),
        );
    }

    private function start(ServerOptions $options): void
    {
        (new ConfigContextInitializer(
            new ConfigContextBuilder($options),
            $this->storage,
        ))->initialize();
    }
}
