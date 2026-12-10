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

use FreeDSx\Ldap\Container\Contributor\ProxyListenerContributor;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\Initialization\StartupChecks;
use PHPUnit\Framework\TestCase;

final class ProxyListenerContributorTest extends TestCase
{
    private RequirementInterface $requirement;

    private AdvisoryInterface $advisory;

    private AdvisoryInterface $servedAdvisory;

    private ProxyListenerContributor $subject;

    protected function setUp(): void
    {
        $this->requirement = $this->createStub(RequirementInterface::class);
        $this->advisory = $this->createStub(AdvisoryInterface::class);
        $this->servedAdvisory = $this->createStub(AdvisoryInterface::class);
        $this->subject = new ProxyListenerContributor(new StartupChecks(
            [$this->requirement],
            [$this->advisory],
            [$this->servedAdvisory],
        ));
    }

    public function test_it_contributes_the_checks_it_was_given(): void
    {
        self::assertSame(
            [[$this->requirement], [$this->advisory], [$this->servedAdvisory]],
            [$this->subject->requirements(), $this->subject->advisories(), $this->subject->servedAdvisories()],
        );
    }

    public function test_each_client_holds_its_socket_and_its_upstream_connection(): void
    {
        self::assertSame(
            2,
            $this->subject->descriptorsPerClient(),
        );
    }

    public function test_it_supports_multiple_workers(): void
    {
        self::assertTrue($this->subject->supportsMultipleWorkers());
    }

    public function test_it_owns_no_settings_in_a_directory(): void
    {
        self::assertFalse($this->subject->directorySettings()->ownsAny());
    }
}
