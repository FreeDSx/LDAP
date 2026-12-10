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

namespace Tests\Unit\FreeDSx\Ldap\Container\Contributor;

use FreeDSx\Ldap\Container\Contributor\DirectoryListenerContributor;
use FreeDSx\Ldap\Server\AccessControl\AccessControlReloader;
use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\Initialization\StartupChecks;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class DirectoryListenerContributorTest extends TestCase
{
    private ServerOptions $options;

    private AccessControlReloader&MockObject $accessControlReloader;

    private RequirementInterface $requirement;

    private AdvisoryInterface $advisory;

    private AdvisoryInterface $servedAdvisory;

    private DirectorySettingsInterface $directorySettings;

    private DirectoryListenerContributor $subject;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::forStorage(PdoConfig::forSqlite('/var/lib/ldap.sqlite'));
        $this->accessControlReloader = $this->createMock(AccessControlReloader::class);
        $this->requirement = $this->createStub(RequirementInterface::class);
        $this->advisory = $this->createStub(AdvisoryInterface::class);
        $this->servedAdvisory = $this->createStub(AdvisoryInterface::class);
        $this->directorySettings = $this->createStub(DirectorySettingsInterface::class);

        $this->subject = new DirectoryListenerContributor(
            new NonResettable(),
            [],
            $this->options->getDatabaseConfig()->getStorageConfig(),
            $this->accessControlReloader,
            new StartupChecks(
                [$this->requirement],
                [$this->advisory],
                [$this->servedAdvisory],
            ),
            $this->directorySettings,
        );
    }

    public function test_it_contributes_the_settings_its_directory_owns(): void
    {
        self::assertSame(
            $this->directorySettings,
            $this->subject->directorySettings(),
        );
    }

    public function test_it_contributes_the_checks_it_was_given(): void
    {
        self::assertSame(
            [[$this->requirement], [$this->advisory], [$this->servedAdvisory]],
            [$this->subject->requirements(), $this->subject->advisories(), $this->subject->servedAdvisories()],
        );
    }

    public function test_a_reloaded_directory_configuration_hands_its_access_policy_to_open_connections(): void
    {
        $reloaded = clone $this->options;
        $this->accessControlReloader->expects(self::once())
            ->method('apply')
            ->with($reloaded);

        $this->subject->applyReload($reloaded);
    }

    public function test_a_reloaded_configuration_of_another_server_type_changes_no_access_policy(): void
    {
        $this->accessControlReloader->expects(self::never())
            ->method('apply');

        $this->subject->applyReload($this->createStub(ServerListenerOptionsInterface::class));
    }

    public function test_each_client_holds_its_socket_plus_its_storage_connection(): void
    {
        self::assertSame(
            3,
            $this->subject->descriptorsPerClient(),
        );
    }
}
