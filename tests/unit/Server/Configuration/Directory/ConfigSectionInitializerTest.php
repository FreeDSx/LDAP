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
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigSectionInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ConfigSectionInitializerTest extends TestCase
{
    private InMemoryStorage $storage;

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->storage = new InMemoryStorage();
        $this->logger = new RecordingLogger();
    }

    public function test_the_first_start_stores_the_configured_search_limits(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));

        self::assertSame(
            '7',
            $this->storedMaxSearchSize(),
        );
    }

    public function test_a_later_start_keeps_the_search_limits_the_directory_holds(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->start($this->optionsWithMaxSearchSize(3));

        self::assertSame(
            '7',
            $this->storedMaxSearchSize(),
        );
    }

    public function test_a_later_start_with_other_configured_limits_warns_that_the_directory_serves_its_own(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->start($this->optionsWithMaxSearchSize(3));

        self::assertSame(
            [SearchLimitsSection::DN],
            $this->logger->valuesOf(
                ServerEvent::ConfigOverridden,
                EventContext::DN,
            ),
        );
    }

    public function test_a_later_start_with_the_same_configured_limits_does_not_warn(): void
    {
        $this->start($this->optionsWithMaxSearchSize(7));
        $this->start($this->optionsWithMaxSearchSize(7));

        self::assertSame(
            [],
            $this->logger->valuesOf(
                ServerEvent::ConfigOverridden,
                EventContext::DN,
            ),
        );
    }

    private function start(ServerOptions $options): void
    {
        (new ConfigSectionInitializer(
            $this->storage,
            $this->storage,
            new ConfigSections([new SearchLimitsSection()]),
            $options,
            new EventLogger(
                $this->logger,
                $options->getEventLogPolicy(),
            ),
        ))->initialize();
    }

    /**
     * @param non-negative-int $maxSearchSize
     */
    private function optionsWithMaxSearchSize(int $maxSearchSize): ServerOptions
    {
        return TestServerOptions::defaults()->setSearchLimitsConfig(new SearchLimitsConfig(
            maxSearchSize: $maxSearchSize,
        ));
    }

    private function storedMaxSearchSize(): ?string
    {
        return $this->storage->find((new Dn(SearchLimitsSection::DN))->normalize())
            ?->get('freeDSxSizeLimit')
            ?->firstValue();
    }
}
