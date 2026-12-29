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
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessControlReloader;
use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\SharedConfigAdoption;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class DirectoryListenerContributorTest extends TestCase
{
    private ServerOptions $options;

    private AccessSettings $access;

    private AccessControlReloader&MockObject $accessControlReloader;

    private ConfigurationChecks $checks;

    private DirectorySettingsInterface $directorySettings;

    private DirectoryListenerContributor $subject;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::forStorage(PdoConfig::forSqlite('/var/lib/ldap.sqlite'));
        $this->access = new AccessSettings(['cn=admin,dc=foo,dc=bar']);
        $this->accessControlReloader = $this->createMock(AccessControlReloader::class);
        $this->checks = new ConfigurationChecks([$this->createStub(RequirementInterface::class)]);
        $this->directorySettings = $this->createStub(DirectorySettingsInterface::class);

        $this->subject = $this->contributing(new ServedSettings(access: $this->access));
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
            $this->checks,
            $this->subject->checks(),
        );
    }

    public function test_an_adopted_configuration_installs_its_access_policy_for_open_connections(): void
    {
        $this->accessControlReloader->expects(self::once())
            ->method('install')
            ->with(
                $this->options,
                $this->access,
            );

        $this->subject->adopt();
    }

    public function test_a_replica_that_could_not_read_the_access_rules_refuses_its_open_connections(): void
    {
        $this->accessControlReloader->expects(self::never())
            ->method('install');
        $this->accessControlReloader->expects(self::once())
            ->method('refuse')
            ->with($this->options);

        $this->contributing(new ServedSettings(
            access: $this->access,
            adoption: new SharedConfigAdoption([ConfigDn::Access->dn()]),
        ))->adopt();
    }

    public function test_a_replica_that_could_not_adopt_another_section_installs_the_access_policy(): void
    {
        $this->accessControlReloader->expects(self::never())
            ->method('refuse');
        $this->accessControlReloader->expects(self::once())
            ->method('install');

        $this->contributing(new ServedSettings(
            access: $this->access,
            adoption: new SharedConfigAdoption([ConfigDn::Limits->dn()]),
        ))->adopt();
    }

    public function test_open_connections_follow_the_access_policy(): void
    {
        self::assertSame(
            $this->accessControlReloader,
            $this->subject->followed(),
        );
    }

    public function test_each_client_holds_its_socket_plus_its_storage_connection(): void
    {
        self::assertSame(
            3,
            $this->subject->descriptorsPerClient(),
        );
    }

    #[TestWith([true, 1])]
    #[TestWith([false, 3])]
    public function test_each_client_holds_only_its_socket_when_query_workers_take_every_read(
        bool $takeEveryRead,
        int $expected,
    ): void {
        $subject = $this->contributing(
            new ServedSettings(access: $this->access),
            new WorkerLimits(
                8,
                4,
                $takeEveryRead,
            ),
        );

        self::assertSame(
            $expected,
            $subject->descriptorsPerClient(),
        );
    }

    private function contributing(
        ServedSettings $settings,
        WorkerLimits $queryWorkers = new WorkerLimits(),
    ): DirectoryListenerContributor {
        return new DirectoryListenerContributor(
            new NonResettable(),
            [],
            $this->options,
            $settings,
            $this->accessControlReloader,
            $this->checks,
            $this->directorySettings,
            $queryWorkers,
        );
    }
}
