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

final class LdapServerReloadTest extends ServerTestCase
{
    private string $reloadFlagFile;

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        $this->reloadFlagFile = sys_get_temp_dir() . '/ldap_reload_flag_' . getmypid() . '.txt';
        @unlink($this->reloadFlagFile);

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            ['--reload-flag-file=' . $this->reloadFlagFile],
        );
    }

    public function tearDown(): void
    {
        @unlink($this->reloadFlagFile);

        parent::tearDown();
    }

    public function testANewConnectionIsServedTheStartingConfigurationBeforeAReload(): void
    {
        self::assertNull($this->advertisedAltServer());
    }

    public function testSighupReloadAppliesTheFileDrivenConfiguration(): void
    {
        file_put_contents(
            $this->reloadFlagFile,
            'reloaded',
        );

        $this->sendServerSignal(SIGHUP);
        $this->waitForServerOutput('configuration reloaded...');

        self::assertSame(
            FileFlagConfigReloader::ALT_SERVER,
            $this->advertisedAltServer(),
        );
    }

    public function testSighupReloadRefusesAConfigurationTheServerWouldRefuseToStartWith(): void
    {
        file_put_contents(
            $this->reloadFlagFile,
            'unstartable',
        );

        $this->sendServerSignal(SIGHUP);
        $this->waitForServerOutput('configuration reloaded...');

        self::assertNull($this->advertisedAltServer());
    }
}
