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

namespace Tests\Integration\FreeDSx\Ldap;

use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

final class LdapServerReloadTest extends ServerTestCase
{
    private FlagFile $reloadFlagFile;

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        $this->reloadFlagFile = FlagFile::absent();

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            ['--reload-flag-file=' . $this->reloadFlagFile->path],
        );
    }

    public function tearDown(): void
    {
        $this->reloadFlagFile->remove();

        parent::tearDown();
    }

    public function testANewConnectionIsServedTheStartingConfigurationBeforeAReload(): void
    {
        self::assertNull($this->advertisedAltServer());
    }

    public function testSighupReloadAppliesTheFileDrivenConfiguration(): void
    {
        $this->reloadFlagFile->write('reloaded');

        $this->sendServerSignal(SIGHUP);
        $this->waitForServerOutput('configuration reloaded...');

        self::assertSame(
            FileFlagConfigReloader::ALT_SERVER,
            $this->advertisedAltServer(),
        );
    }

    public function testSighupReloadRefusesAConfigurationTheServerWouldRefuseToStartWith(): void
    {
        $this->reloadFlagFile->write('unstartable');

        $this->sendServerSignal(SIGHUP);
        $this->waitForServerOutput('configuration reloaded...');

        self::assertNull($this->advertisedAltServer());
    }
}
